#ifndef __HEADERS_H
#define __HEADERS_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define NS_PER_SEC 1000000000ULL

#ifdef DEBUG_XDP
#define XDP_DBG(fmt, ...) bpf_printk(fmt, ##__VA_ARGS__)
#else
#define XDP_DBG(fmt, ...) do {} while (0)
#endif

struct icmphdr {
  __u8		type;
  __u8		code;
  __sum16	checksum;
  union {
	struct {
		__be16	id;
		__be16	sequence;
	} echo;
	__be32	gateway;
	struct {
		__be16	__unused;
		__be16	mtu;
	} frag;
	__u8	reserved[4];
  } un;
};

#define ICMP_ECHO		8
#define ICMP_ECHOREPLY		0

#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

enum xdp_action_target {
    ACTION_PASS = 0,
    ACTION_DROP = 1,
    ACTION_TX = 2,
    ACTION_REDIRECT = 3,
    ACTION_NAT = 4
};

enum xdp_event_type {
    EVENT_RULE_DROP = 1,
    EVENT_AUTO_BAN = 2,
    EVENT_AUTO_DROP = 3,
    EVENT_REDIRECT = 4
};

/* 24 bytes: Python struct '<IIIIQ' */
struct action_cfg {
    __u32 target;
    __u32 new_ip;
    __u32 ifindex;
    __u32 _pad;
    __u64 dropped_packets;
};

/* 16 bytes: Python struct '<IIII' */
struct guard_config {
    __u32 auto_mitigate_enabled;
    __u32 pps_threshold;
    __u32 ban_ttl_sec;
    __u32 syn_only;
};

/* 24 bytes */
struct rate_state {
    __u64 window_start_ns;
    __u64 pkt_count;
    __u64 ban_until_ns;
};

/* 32 bytes: Python struct '<QIIHHBBBBQ' */
struct xdp_event {
    __u64 timestamp_ns;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u8 action;
    __u8 event_type;
    __u8 tcp_flags;
    __u64 pps_estimate;
};

#define BOUNDS_CHECK(pointer, type, data_end) \
    do { \
        if ((void *)(pointer) + sizeof(type) > (void *)(data_end)) \
            return XDP_PASS; \
    } while(0)

#endif // __HEADERS_H
