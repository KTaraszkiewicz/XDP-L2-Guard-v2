#include "headers.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct action_cfg);
    __uint(max_entries, 10000);
} action_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 256);
} dev_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} total_dropped SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 65536);
} src_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct guard_config);
    __uint(max_entries, 1);
} guard_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);
    __type(value, struct rate_state);
    __uint(max_entries, 65536);
} rate_limit_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events_rb SEC(".maps");

static __always_inline void swap_mac(struct ethhdr *eth) {
    __u8 tmp[ETH_ALEN];
    __builtin_memcpy(tmp, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp, ETH_ALEN);
}

static __always_inline void swap_ip(struct iphdr *ip) {
    __u32 tmp = ip->saddr;
    ip->saddr = ip->daddr;
    ip->daddr = tmp;
}

static __always_inline void update_ip_checksum(struct iphdr *ip, __u32 new_daddr) {
    __u32 old_daddr = ip->daddr;
    __u32 csum = ~bpf_ntohs(ip->check) & 0xFFFF;
    csum += (~(old_daddr & 0xFFFF) & 0xFFFF) + (new_daddr & 0xFFFF);
    csum += (~(old_daddr >> 16) & 0xFFFF) + (new_daddr >> 16);
    while (csum >> 16) csum = (csum & 0xFFFF) + (csum >> 16);
    ip->check = bpf_htons(~csum & 0xFFFF);
    ip->daddr = new_daddr;
}

static __always_inline void inc_total_dropped(void) {
    __u32 key = 0;
    __u64 *val = bpf_map_lookup_elem(&total_dropped, &key);
    if (val) {
        (*val) += 1;
    }
}

static __always_inline void emit_event(
    __u64 ts,
    __u32 src_ip,
    __u32 dst_ip,
    __u16 src_port,
    __u16 dst_port,
    __u8 protocol,
    __u8 action,
    __u8 event_type,
    __u8 tcp_flags,
    __u64 pps_estimate
) {
    struct xdp_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(struct xdp_event), 0);
    if (!ev) {
        return;
    }
    ev->timestamp_ns = ts;
    ev->src_ip = src_ip;
    ev->dst_ip = dst_ip;
    ev->src_port = src_port;
    ev->dst_port = dst_port;
    ev->protocol = protocol;
    ev->action = action;
    ev->event_type = event_type;
    ev->tcp_flags = tcp_flags;
    ev->pps_estimate = pps_estimate;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline void extract_l4_meta(
    struct iphdr *ip,
    void *data_end,
    __u16 *src_port,
    __u16 *dst_port,
    __u8 *tcp_flags
) {
    *src_port = 0;
    *dst_port = 0;
    *tcp_flags = 0;

    if (ip->ihl != 5) {
        return;
    }

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + sizeof(struct iphdr);
        if ((void *)(tcp + 1) <= data_end) {
            *src_port = bpf_ntohs(tcp->source);
            *dst_port = bpf_ntohs(tcp->dest);
            *tcp_flags = ((const __u8 *)tcp)[13];
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + sizeof(struct iphdr);
        if ((void *)(udp + 1) <= data_end) {
            *src_port = bpf_ntohs(udp->source);
            *dst_port = bpf_ntohs(udp->dest);
        }
    }
}

SEC("xdp")
int xdp_drop_logic(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    BOUNDS_CHECK(eth, struct ethhdr, data_end);

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = data + sizeof(struct ethhdr);
    BOUNDS_CHECK(ip, struct iphdr, data_end);

    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;
    __u16 src_port = 0;
    __u16 dst_port = 0;
    __u8 tcp_flags = 0;
    extract_l4_meta(ip, data_end, &src_port, &dst_port, &tcp_flags);

    /* Lock-free per-CPU packet counter */
    __u64 *pkt_count = bpf_map_lookup_elem(&src_stats_map, &src_ip);
    if (pkt_count) {
        (*pkt_count) += 1;
    } else {
        __u64 init_count = 1;
        bpf_map_update_elem(&src_stats_map, &src_ip, &init_count, BPF_ANY);
    }

    /* Autonomous PPS flood detection & mitigation */
    __u32 cfg_key = 0;
    struct guard_config *gcfg = bpf_map_lookup_elem(&guard_cfg_map, &cfg_key);
    if (gcfg && gcfg->auto_mitigate_enabled == 1 && gcfg->pps_threshold > 0) {
        __u8 check_rate = 1;
        if (gcfg->syn_only == 1) {
            if (ip->protocol != IPPROTO_TCP ||
                (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) != TCP_FLAG_SYN) {
                check_rate = 0;
            }
        }

        if (check_rate) {
            __u64 now = bpf_ktime_get_ns();
            struct rate_state *state = bpf_map_lookup_elem(&rate_limit_map, &src_ip);
            if (!state) {
                struct rate_state init_state = {
                    .window_start_ns = now,
                    .pkt_count = 1,
                    .ban_until_ns = 0,
                };
                bpf_map_update_elem(&rate_limit_map, &src_ip, &init_state, BPF_ANY);
            } else {
                if (state->ban_until_ns > now) {
                    state->pkt_count += 1;
                    inc_total_dropped();
                    if ((state->pkt_count & 1023ULL) == 0) {
                        emit_event(
                            now, src_ip, dst_ip, src_port, dst_port,
                            ip->protocol, ACTION_DROP, EVENT_AUTO_DROP,
                            tcp_flags, state->pkt_count
                        );
                    }
                    return XDP_DROP;
                }

                if (now - state->window_start_ns > NS_PER_SEC) {
                    state->window_start_ns = now;
                    state->pkt_count = 1;
                } else {
                    state->pkt_count += 1;
                }

                if (state->pkt_count > gcfg->pps_threshold) {
                    __u64 ttl = gcfg->ban_ttl_sec > 0 ? (__u64)gcfg->ban_ttl_sec : 60ULL;
                    state->ban_until_ns = now + ttl * NS_PER_SEC;
                    inc_total_dropped();
                    emit_event(
                        now, src_ip, dst_ip, src_port, dst_port,
                        ip->protocol, ACTION_DROP, EVENT_AUTO_BAN,
                        tcp_flags, state->pkt_count
                    );
                    XDP_DBG("XDP: auto-ban src_ip=%pI4 pps=%llu", &src_ip, state->pkt_count);
                    return XDP_DROP;
                }
            }
        }
    }

    /* Manual policy lookup */
    struct action_cfg *cfg = bpf_map_lookup_elem(&action_map, &src_ip);
    XDP_DBG("XDP: lookup src_ip=%pI4 hex=%x cfg=%p", &src_ip, src_ip, cfg);

    if (!cfg) {
        return XDP_PASS;
    }

    switch (cfg->target) {
        case ACTION_DROP: {
            inc_total_dropped();
            __u64 dropped = __sync_add_and_fetch(&cfg->dropped_packets, 1);
            if (dropped == 1 || (dropped & 1023ULL) == 0) {
                emit_event(
                    bpf_ktime_get_ns(), src_ip, dst_ip, src_port, dst_port,
                    ip->protocol, ACTION_DROP, EVENT_RULE_DROP,
                    tcp_flags, dropped
                );
            }
            return XDP_DROP;
        }

        case ACTION_TX: {
            if (ip->protocol == IPPROTO_ICMP) {
                struct icmphdr *icmp = (void *)ip + sizeof(struct iphdr);
                BOUNDS_CHECK(icmp, struct icmphdr, data_end);

                if (icmp->type == ICMP_ECHO) {
                    icmp->type = ICMP_ECHOREPLY;
                    __u32 temp_csum = bpf_ntohs(icmp->checksum) + 0x0800;
                    if (temp_csum > 0xFFFF) {
                        temp_csum -= 0xFFFF;
                    }
                    icmp->checksum = bpf_htons(temp_csum);

                    swap_mac(eth);
                    swap_ip(ip);
                    return XDP_TX;
                }
            }
            return XDP_PASS;
        }

        case ACTION_REDIRECT: {
            if (cfg->new_ip) {
                update_ip_checksum(ip, cfg->new_ip);
            }
            int err = bpf_redirect_map(&dev_map, cfg->ifindex, 0);
            emit_event(
                bpf_ktime_get_ns(), src_ip, cfg->new_ip ? cfg->new_ip : dst_ip,
                src_port, dst_port, ip->protocol, ACTION_REDIRECT, EVENT_REDIRECT,
                tcp_flags, 0
            );
            XDP_DBG("XDP: redirect dnat=%pI4 ifindex=%u res=%d", &cfg->new_ip, cfg->ifindex, err);
            return err;
        }

        case ACTION_NAT: {
            update_ip_checksum(ip, cfg->new_ip);
            return XDP_PASS;
        }

        case ACTION_PASS:
        default:
            return XDP_PASS;
    }
}

char _license[] SEC("license") = "GPL";
