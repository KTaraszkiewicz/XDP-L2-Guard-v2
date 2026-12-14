import json

from control_plane.bpf_codec import ACTION_DROP, GuardConfig, bytes_to_hex, pack_action_cfg, pack_guard_cfg
from control_plane.guard import CmdResult, main


class FakeRunner:
    def __init__(self, responses: dict[str, CmdResult] | None = None) -> None:
        self.commands: list[str] = []
        self.responses = responses or {}

    def __call__(self, cmd: str) -> CmdResult:
        self.commands.append(cmd)
        if "bpftool map list | grep -m 1 action_map" in cmd:
            return CmdResult(0, "10: hash  name action_map\n")
        if "bpftool map list | grep -m 1 dev_map" in cmd:
            return CmdResult(0, "11: devmap  name dev_map\n")
        if "bpftool map list | grep -m 1 guard_cfg_map" in cmd:
            return CmdResult(0, "12: array  name guard_cfg_map\n")
        if "ip -o link show dev eth1" in cmd:
            return CmdResult(0, "4: eth1: <BROADCAST,MULTICAST,UP> mtu 1500\n")
        for key, res in self.responses.items():
            if key in cmd:
                return res
        return CmdResult(0, "")


def test_guard_add_drop_and_delete() -> None:
    runner = FakeRunner()
    rc_add = main(["-A", "-s", "192.168.1.100", "-j", "DROP"], cmd_runner=runner)
    assert rc_add == 0
    assert any("bpftool map update id 10 key hex c0 a8 01 64" in c for c in runner.commands)

    rc_del = main(["-D", "-d", "192.168.1.100"], cmd_runner=runner)
    assert rc_del == 0
    assert any("bpftool map delete id 10 key hex c0 a8 01 64" in c for c in runner.commands)


def test_guard_add_nat_and_redirect() -> None:
    runner = FakeRunner()
    rc_nat = main(["-A", "-d", "10.0.0.50", "-j", "NAT", "--to-destination", "10.0.0.200"], cmd_runner=runner)
    assert rc_nat == 0

    rc_redir = main(["-A", "-d", "10.0.0.60", "-j", "REDIRECT", "--oif", "eth1"], cmd_runner=runner)
    assert rc_redir == 0
    assert any("bpftool map update id 11 key hex 04 00 00 00 value hex 04 00 00 00" in c for c in runner.commands)


def test_guard_list_rules(capsys) -> None:
    raw_val = bytes_to_hex(pack_action_cfg(ACTION_DROP, dropped_packets=15)).split()
    dump = json.dumps([{"key": ["0a", "00", "00", "01"], "value": raw_val}])
    runner = FakeRunner(responses={"bpftool -j map dump id 10": CmdResult(0, dump)})

    rc = main(["-L"], cmd_runner=runner)
    assert rc == 0
    out = capsys.readouterr().out
    assert "10.0.0.1" in out
    assert "DROP" in out
    assert "15" in out


def test_guard_auto_mitigate_and_show_config(capsys) -> None:
    cfg_hex = bytes_to_hex(
        pack_guard_cfg(GuardConfig(auto_mitigate_enabled=True, pps_threshold=500, ban_ttl_sec=120, syn_only=True))
    ).split()
    dump = json.dumps([{"key": ["00", "00", "00", "00"], "value": cfg_hex}])
    runner = FakeRunner(responses={"bpftool -j map dump id 12": CmdResult(0, dump)})

    rc_set = main(
        ["--auto-mitigate", "on", "--pps-threshold", "500", "--ban-ttl", "120", "--syn-only"],
        cmd_runner=runner,
    )
    assert rc_set == 0
    expected_hex = bytes_to_hex(
        pack_guard_cfg(GuardConfig(auto_mitigate_enabled=True, pps_threshold=500, ban_ttl_sec=120, syn_only=True))
    )
    assert any(f"bpftool map update id 12 key hex 00 00 00 00 value hex {expected_hex}" in c for c in runner.commands)

    rc_show = main(["--show-config"], cmd_runner=runner)
    assert rc_show == 0
    out = capsys.readouterr().out
    assert "Auto-Mitigate: ON" in out
    assert "PPS Threshold: 500" in out
    assert "Ban TTL: 120s" in out
    assert "SYN-Only: YES" in out
