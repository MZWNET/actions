#!/usr/bin/env python3
import argparse
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser(description="Patch hiddify-sing-box for SFA or SFW builds")
parser.add_argument("--platform", choices=("android", "windows"), default="android")
args = parser.parse_args()

# Hiddify v6.0.0 pinned a tailscale commit with a byte-vs-uint32 initiation type mismatch
magicsock_go = Path("replace/tailscale/wgengine/magicsock/magicsock.go")
if magicsock_go.is_file():
    magicsock_raw = magicsock_go.read_text()
    if "b[0] == device.MessageInitiationType" in magicsock_raw:
        magicsock_go.write_text(
            magicsock_raw.replace(
                "b[0] == device.MessageInitiationType",
                "binary.LittleEndian.Uint32(b) == device.DefaultMessageInitiationType",
            )
        )

# Strip Hiddify-only SystemCertificates from PlatformInterface; Android loads system CAs natively
platform_go = Path("experimental/libbox/platform.go")
platform_raw = platform_go.read_text()
if re.search(r"^\s*SystemCertificates\(", platform_raw, re.M):
    platform_text, stripped = re.subn(r"^\tSystemCertificates\([^\n]*\n", "", platform_raw, flags=re.M)
    if stripped == 0 or "SystemCertificates(" in platform_text:
        raise RuntimeError(f"Failed to strip SystemCertificates from {platform_go}")
    platform_go.write_text(platform_text)

    service_go = Path("experimental/libbox/service.go")
    service_text, replaced = re.subn(
        r"(func \(w \*platformInterfaceWrapper\) SystemCertificates\(\) \[\]string \{)\n.*?\n\}",
        r"\1\n\treturn nil\n}",
        service_go.read_text(),
        count=1,
        flags=re.S,
    )
    if replaced != 1 or "iif.SystemCertificates(" in service_text:
        raise RuntimeError(f"Failed to stub SystemCertificates in {service_go}")
    service_go.write_text(service_text)

# SFA rebased dev onto main after adding ShellSession.stderrFD (upstream sing-box e08fe30a2e)
ssh_shell_go = Path("experimental/libbox/ssh_shell.go")
if ssh_shell_go.is_file():
    ssh_shell_raw = ssh_shell_go.read_text()
    if "StderrFD(" not in ssh_shell_raw:
        ssh_shell_marker = "\tMasterFD() int32\n"
        if ssh_shell_marker not in ssh_shell_raw:
            raise RuntimeError(f"Expected MasterFD in {ssh_shell_go}")
        ssh_shell_go.write_text(
            ssh_shell_raw.replace(ssh_shell_marker, ssh_shell_marker + "\tStderrFD() int32\n", 1)
        )

        native_shell_go = Path("experimental/libbox/native_shell_session.go")
        native_shell_raw = native_shell_go.read_text()
        native_master_fn = "func (s *nativeShellSession) MasterFD() int32 {\n\treturn int32(s.shell.MasterFD())\n}\n"
        if native_master_fn not in native_shell_raw:
            raise RuntimeError(f"Expected MasterFD method in {native_shell_go}")
        native_stderr_fn = "\nfunc (s *nativeShellSession) StderrFD() int32 {\n\treturn -1\n}\n"
        native_shell_go.write_text(
            native_shell_raw.replace(native_master_fn, native_master_fn + native_stderr_fn, 1)
        )

# Break recursive CommandServer -> platformHandler -> WriteMessage promotion loop on LevelMessageWriter
platform_handler_go = Path("daemon/h_platform.go")
if platform_handler_go.is_file():
    handler_raw = platform_handler_go.read_text()
    if "s.handler.(LevelMessageWriter)" in handler_raw:
        handler_text, replaced = re.subn(
            r"func \(s \*StartedService\) writeToHandler\(level log\.Level, message string\) \{.*?\n\}",
            "func (s *StartedService) writeToHandler(level log.Level, message string) {\n\tif s.debug {\n\t\ts.handler.WriteDebugMessage(message)\n\t}\n}",
            handler_raw,
            count=1,
            flags=re.S,
        )
        if replaced != 1 or "s.handler.(LevelMessageWriter)" in handler_text:
            raise RuntimeError(f"Failed to patch {platform_handler_go}")
        platform_handler_go.write_text(handler_text)

# Tailscale magicsock manages its own sockets; wireguard-go BindUpdate closes them without reopening
handshake_rebind_go = Path("replace/wireguard-go/device/h_handshake_rebind.go")
if handshake_rebind_go.is_file():
    rebind_raw = handshake_rebind_go.read_text()
    rebind_guard = "\tif _, ok := device.net.bind.(interface{ Rebind() }); ok {\n\t\treturn\n\t}\n"
    if rebind_guard not in rebind_raw:
        rebind_header = "func (peer *Peer) rebindAfterFailedHandshake(trigger string) {\n\tdevice := peer.device\n"
        if rebind_header not in rebind_raw:
            raise RuntimeError(f"Expected rebindAfterFailedHandshake header not found in {handshake_rebind_go}")
        handshake_rebind_go.write_text(rebind_raw.replace(rebind_header, rebind_header + rebind_guard, 1))

def replace_once(text: str, old: str, new: str, path: Path) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence of anchor in {path}, found {count}: {old!r}")
    return text.replace(old, new, 1)

# Gate /derp behind verify_client_endpoint readiness and remove the unauthenticated /bootstrap-dns proxy route
derp_service_go = Path("service/derp/service.go")
if derp_service_go.is_file():
    derp_text = derp_service_go.read_text()
    if "d.verifyReady." not in derp_text:
        if '"sync/atomic"' not in derp_text:
            derp_text = replace_once(
                derp_text,
                '\t"strings"\n',
                '\t"strings"\n\t"sync/atomic"\n',
                derp_service_go,
            )
        derp_text = replace_once(
            derp_text,
            "\tverifyClientEndpoint []string\n",
            "\tverifyClientEndpoint []string\n\tverifyReady          atomic.Bool\n",
            derp_service_go,
        )
        derp_text = replace_once(
            derp_text,
            '\t\tderpHandler = addWebSocketSupport(server, derpHandler)\n\t\tderpMux.Handle("/derp", derpHandler)\n',
            '\t\td.verifyReady.Store(len(d.verifyClientEndpoint) == 0)\n\t\tderpHandler = addWebSocketSupport(server, derpHandler)\n\t\tderpMux.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\t\tif !d.verifyReady.Load() {\n\t\t\t\thttp.Error(w, "DERP client verifier not ready", http.StatusServiceUnavailable)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tderpHandler.ServeHTTP(w, r)\n\t\t}))\n',
            derp_service_go,
        )
        derp_text = replace_once(
            derp_text,
            '\t\tderpMux.HandleFunc("/bootstrap-dns", tsweb.BrowserHeaderHandlerFunc(handleBootstrapDNS(d.ctx)))\n',
            "",
            derp_service_go,
        )
        derp_text = replace_once(
            derp_text,
            "\t\t\td.server.SetVerifyClientLocalClient(endpoints)\n",
            "\t\t\td.server.SetVerifyClientLocalClient(endpoints)\n\t\t\td.verifyReady.Store(true)\n",
            derp_service_go,
        )
        derp_service_go.write_text(derp_text)

# Separate myInterfaces from defaultInterfaceAccess to avoid re-entrant deadlocks during interface update callbacks
libbox_monitor_go = Path("experimental/libbox/monitor.go")
if libbox_monitor_go.is_file():
    monitor_text = libbox_monitor_go.read_text()
    if "m.myInterfacesAccess.Lock()" not in monitor_text:
        if '"sync"' not in monitor_text:
            monitor_text = replace_once(
                monitor_text,
                "import (\n",
                'import (\n\t"sync"\n',
                libbox_monitor_go,
            )
        monitor_text = replace_once(
            monitor_text,
            "\tmyInterfaces                []string\n",
            "\tmyInterfacesAccess          sync.Mutex\n\tmyInterfaces                []string\n",
            libbox_monitor_go,
        )
        monitor_text = replace_once(
            monitor_text,
            "func (m *platformDefaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {\n\tm.defaultInterfaceAccess.Lock()\n\tdefer m.defaultInterfaceAccess.Unlock()\n\tm.myInterfaces = append(m.myInterfaces, interfaceName)\n}\n\nfunc (m *platformDefaultInterfaceMonitor) MyInterfaces() []string {\n\tm.defaultInterfaceAccess.Lock()\n\tdefer m.defaultInterfaceAccess.Unlock()\n\treturn m.myInterfaces\n}",
            "func (m *platformDefaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {\n\tm.myInterfacesAccess.Lock()\n\tdefer m.myInterfacesAccess.Unlock()\n\tm.myInterfaces = append(m.myInterfaces, interfaceName)\n}\n\nfunc (m *platformDefaultInterfaceMonitor) MyInterfaces() []string {\n\tm.myInterfacesAccess.Lock()\n\tdefer m.myInterfacesAccess.Unlock()\n\treturn append([]string(nil), m.myInterfaces...)\n}",
            libbox_monitor_go,
        )
        libbox_monitor_go.write_text(monitor_text)

# SFA rebased dev onto main and squashed VPNAuthLinks/RequestVPNDeviceCode into unified VPN auth
vpn_types_go = Path("experimental/libbox/command_types_vpn.go")
if vpn_types_go.is_file():
    vpn_types_text = vpn_types_go.read_text()
    if "type VPNAuthLinks struct" not in vpn_types_text:
        if '"net/url"' not in vpn_types_text:
            vpn_types_text = replace_once(
                vpn_types_text,
                '\t"context"\n',
                '\t"context"\n\t"net/url"\n',
                vpn_types_go,
            )
        # sing-ffi < v0.1.0-beta.9 turns URLs into Kotlin urLs, whereas C# keeps the Go field name for SFW
        urls_field = "Urls" if args.platform == "android" else "URLs"
        vpn_types_text = replace_once(
            vpn_types_text,
            "\tOpenURL    string\n\tHasBrowser bool\n\tBrowser    VPNBrowserRequest\n}\n",
            f"\tOpenURL    string\n\tHasBrowser bool\n\tBrowser    VPNBrowserRequest\n\tHasLinks   bool\n\tLinks      VPNAuthLinks\n}}\n\ntype VPNAuthLinks struct {{\n\t{urls_field}                 []VPNAuthURL\n\tCanRequestDeviceCode bool\n}}\n\ntype VPNAuthURL struct {{\n\tURL      string\n\tLocal    bool\n\tCode     string\n\tDeadline int64\n}}\n",
            vpn_types_go,
        )
        vpn_types_text = replace_once(
            vpn_types_text,
            "func (c *CommandClient) CancelVPNAuthChallenge(target VPNAuthTarget) error {\n",
            'func (c *CommandClient) RequestVPNDeviceCode(target VPNAuthTarget) error {\n\treturn E.New("device code authentication is not supported")\n}\n\nfunc (c *CommandClient) CancelVPNAuthChallenge(target VPNAuthTarget) error {\n',
            vpn_types_go,
        )
        vpn_types_text = replace_once(
            vpn_types_text,
            "\t\tOpenURL:  challenge.GetOpenURL(),\n\t}\n",
            f'\t\tOpenURL:  challenge.GetOpenURL(),\n\t}}\n\tif parsed, err := url.Parse(result.OpenURL); err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Hostname() != "" {{\n\t\tresult.HasLinks = true\n\t\tresult.Links = VPNAuthLinks{{\n\t\t\t{urls_field}: []VPNAuthURL{{{{URL: result.OpenURL, Deadline: challenge.Deadline}}}},\n\t\t}}\n\t}}\n',
            vpn_types_go,
        )
        vpn_types_go.write_text(vpn_types_text)

# SFW bc125cd666+ added Subtype to ReportEntry for goroutine leak crash reports
if args.platform == "windows":
    client_reports_go = Path("experimental/libbox/command_client_reports.go")
    sfw_reports_cs = Path("../sing-box-for-windows/SFW/Tools/Reports.cs")
    if (
        client_reports_go.is_file()
        and sfw_reports_cs.is_file()
        and "Entry.Subtype" in sfw_reports_cs.read_text(encoding="utf-8")
    ):
        reports_text = client_reports_go.read_text(encoding="utf-8")
        if "Subtype" not in reports_text:
            reports_text = replace_once(
                reports_text,
                "type ReportEntry struct {\n\tName       string\n\tRecordedAt int64\n\tIsRead     bool\n}\n",
                "type ReportEntry struct {\n\tName       string\n\tRecordedAt int64\n\tIsRead     bool\n\tSubtype    string\n}\n",
                client_reports_go,
            )
            client_reports_go.write_text(reports_text, encoding="utf-8")

# Synchronize netmon's interface getter across hot reloads that start the replacement endpoint before closing the old one
netmon_state_go = Path("replace/tailscale/net/netmon/state.go")
if netmon_state_go.is_file():
    state_text = netmon_state_go.read_text()
    if "altNetInterfaces atomic.Pointer" not in state_text:
        if '"sync/atomic"' not in state_text:
            state_text = replace_once(
                state_text,
                '\t"strings"\n',
                '\t"strings"\n\t"sync/atomic"\n',
                netmon_state_go,
            )
        state_text = replace_once(
            state_text,
            "var altNetInterfaces func() ([]Interface, error)\n\n// RegisterInterfaceGetter sets the function that's used to query\n// the system network interfaces.\nfunc RegisterInterfaceGetter(getInterfaces func() ([]Interface, error)) {\n\taltNetInterfaces = getInterfaces\n}",
            "var altNetInterfaces atomic.Pointer[func() ([]Interface, error)]\n\n// RegisterInterfaceGetter sets the function that's used to query\n// the system network interfaces.\nfunc RegisterInterfaceGetter(getInterfaces func() ([]Interface, error)) {\n\tif getInterfaces == nil {\n\t\taltNetInterfaces.Store(nil)\n\t\treturn\n\t}\n\taltNetInterfaces.Store(&getInterfaces)\n}",
            netmon_state_go,
        )
        state_text = replace_once(
            state_text,
            "func netInterfaces() ([]Interface, error) {\n\tif altNetInterfaces != nil {\n\t\treturn altNetInterfaces()\n\t}",
            "func netInterfaces() ([]Interface, error) {\n\tif getInterfaces := altNetInterfaces.Load(); getInterfaces != nil {\n\t\treturn (*getInterfaces)()\n\t}",
            netmon_state_go,
        )
        netmon_state_go.write_text(state_text)

# Exclude sing-box's own TUN interfaces so Tailscale does not advertise 198.51.100.1 as a local endpoint
system_binding_go = Path("protocol/tailscale/system_binding.go")
if system_binding_go.is_file():
    binding_text = system_binding_go.read_text()
    if "filterExternalInterfaces" not in binding_text:
        if "binding.interfaceFinder = interfaceFinder" in binding_text:
            binding_text = replace_once(
                binding_text,
                "type systemBinding struct {\n\tinterfaceFinder control.InterfaceFinder\n",
                "type systemBinding struct {\n\tinterfaceFinder  control.InterfaceFinder\n\tinterfaceMonitor tun.DefaultInterfaceMonitor\n",
                system_binding_go,
            )
            binding_text = replace_once(
                binding_text,
                "common.Map(interfaceFinder.Interfaces(), func(it control.Interface) netmon.Interface {",
                "common.Map(filterExternalInterfaces(interfaceFinder.Interfaces(), interfaceMonitor), func(it control.Interface) netmon.Interface {",
                system_binding_go,
            )
            binding_text = replace_once(
                binding_text,
                "\t\tbinding.interfaceFinder = interfaceFinder\n",
                "\t\tbinding.interfaceFinder = interfaceFinder\n\t\tbinding.interfaceMonitor = interfaceMonitor\n",
                system_binding_go,
            )
            binding_text = replace_once(
                binding_text,
                "\tlastInterfaces := b.interfaceFinder.Interfaces()\n\telement := b.interfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {\n\t\taccess.Lock()\n\t\tchanged := !slices.EqualFunc(lastInterfaces, interfaces, control.Interface.Equals)\n\t\tlastInterfaces = interfaces\n",
                "\tlastInterfaces := filterExternalInterfaces(b.interfaceFinder.Interfaces(), b.interfaceMonitor)\n\telement := b.interfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {\n\t\tfiltered := filterExternalInterfaces(interfaces, b.interfaceMonitor)\n\t\taccess.Lock()\n\t\tchanged := !slices.EqualFunc(lastInterfaces, filtered, control.Interface.Equals)\n\t\tlastInterfaces = filtered\n",
                system_binding_go,
            )
        elif "network.InterfaceFinder().Interfaces()" in binding_text:
            binding_text = replace_once(
                binding_text,
                "\tif platformInterface != nil && platformInterface.UsePlatformNetworkInterfaces() {\n\t\terr := network.UpdateInterfaces()\n\t\tif err != nil {\n\t\t\treturn systemBinding{}, err\n\t\t}\n\t\tnetmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {\n\t\t\treturn common.Map(network.InterfaceFinder().Interfaces(), func(it control.Interface) netmon.Interface {",
                "\tif platformInterface != nil && platformInterface.UsePlatformNetworkInterfaces() {\n\t\terr := network.UpdateInterfaces()\n\t\tif err != nil {\n\t\t\treturn systemBinding{}, err\n\t\t}\n\t}\n\tif interfaceMonitor := network.InterfaceMonitor(); interfaceMonitor != nil {\n\t\tinterfaceFinder := network.InterfaceFinder()\n\t\tnetmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {\n\t\t\treturn common.Map(filterExternalInterfaces(interfaceFinder.Interfaces(), interfaceMonitor), func(it control.Interface) netmon.Interface {",
                system_binding_go,
            )
            binding_text = replace_once(
                binding_text,
                "defaultInterface := network.InterfaceMonitor().DefaultInterface()",
                "defaultInterface := interfaceMonitor.DefaultInterface()",
                system_binding_go,
            )
        else:
            raise RuntimeError(f"Unexpected layout in {system_binding_go}")
        binding_text += (
            "\nfunc filterExternalInterfaces(interfaces []control.Interface, interfaceMonitor tun.DefaultInterfaceMonitor) []control.Interface {\n"
            "\tif interfaceMonitor == nil {\n"
            "\t\treturn interfaces\n"
            "\t}\n"
            "\tmyInterfaces := interfaceMonitor.MyInterfaces()\n"
            "\tif len(myInterfaces) == 0 {\n"
            "\t\treturn interfaces\n"
            "\t}\n"
            "\treturn common.Filter(interfaces, func(it control.Interface) bool {\n"
            "\t\treturn !common.Contains(myInterfaces, it.Name)\n"
            "\t})\n"
            "}\n"
        )
        system_binding_go.write_text(binding_text)

# Clear cached history without mutating shared URLTestHistory pointers or keeping FailedDelay metadata
urltest_go = Path("common/urltest/urltest.go")
if urltest_go.is_file():
    urltest_text = urltest_go.read_text()
    if "func (s *HistoryStorage) ClearURLTestHistory(" not in urltest_text:
        urltest_text = replace_once(
            urltest_text,
            "\tdelayHistory map[string]*adapter.URLTestHistory\n",
            "\tdelayHistory map[string]*adapter.URLTestHistory\n\tclearSeq     map[string]uint64\n\towners       map[string]adapter.Outbound\n",
            urltest_go,
        )
        urltest_text = replace_once(
            urltest_text,
            "func (s *HistoryStorage) DeleteURLTestHistory(tag string) {\n",
            "func (s *HistoryStorage) ClearURLTestHistoryQuiet(tag string) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.access.Lock()\n\tif s.clearSeq == nil {\n\t\ts.clearSeq = make(map[string]uint64)\n\t}\n\ts.clearSeq[tag]++\n\tdelete(s.delayHistory, tag)\n\ts.access.Unlock()\n}\n\nfunc (s *HistoryStorage) ClearURLTestHistory(tag string) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.ClearURLTestHistoryQuiet(tag)\n\ts.notifyUpdated()\n}\n\nfunc (s *HistoryStorage) SyncURLTestOwners(owners map[string]adapter.Outbound) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.access.Lock()\n\tif s.clearSeq == nil {\n\t\ts.clearSeq = make(map[string]uint64)\n\t}\n\tfor tag, prev := range s.owners {\n\t\tif cur, ok := owners[tag]; !ok || cur != prev {\n\t\t\ts.clearSeq[tag]++\n\t\t}\n\t}\n\ts.owners = owners\n\ts.access.Unlock()\n}\n\nfunc (s *HistoryStorage) URLTestGeneration(tag string, detour adapter.Outbound) (clearSeq uint64, detourEpoch uint64) {\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\tif s == nil {\n\t\treturn 0, detourEpoch\n\t}\n\ts.access.RLock()\n\tclearSeq = s.clearSeq[tag]\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\ts.access.RUnlock()\n\treturn clearSeq, detourEpoch\n}\n\nfunc (s *HistoryStorage) clearIfDisabled(tag string, clearSeq uint64, detourEpoch uint64, detour adapter.Outbound) {\n\tif s == nil {\n\t\treturn\n\t}\n\tvar changed bool\n\ts.access.Lock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, ok := s.owners[tag]; !ok || owner != detour {\n\t\t\ts.access.Unlock()\n\t\t\treturn\n\t\t}\n\t}\n\tif _, existed := s.delayHistory[tag]; existed && s.clearSeq[tag] == clearSeq {\n\t\tdisabled := false\n\t\tif checker, ok := detour.(interface{ CanURLTest() bool }); ok && !checker.CanURLTest() {\n\t\t\tdisabled = true\n\t\t}\n\t\tsameEpoch := true\n\t\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\t\tsameEpoch = ep.URLTestEpoch() == detourEpoch\n\t\t}\n\t\tif disabled && sameEpoch {\n\t\t\tif s.clearSeq == nil {\n\t\t\t\ts.clearSeq = make(map[string]uint64)\n\t\t\t}\n\t\t\ts.clearSeq[tag]++\n\t\t\tdelete(s.delayHistory, tag)\n\t\t\tchanged = true\n\t\t}\n\t}\n\ts.access.Unlock()\n\tif changed {\n\t\ts.notifyUpdated()\n\t}\n}\n\nfunc (s *HistoryStorage) PrepareURLTestProbe(tag string, detour adapter.Outbound) (clearSeq uint64, detourEpoch uint64, ok bool) {\n\tif s == nil {\n\t\tif checker, has := detour.(interface{ CanURLTest() bool }); has && !checker.CanURLTest() {\n\t\t\treturn 0, 0, false\n\t\t}\n\t\tif ep, has := detour.(interface{ URLTestEpoch() uint64 }); has {\n\t\t\tdetourEpoch = ep.URLTestEpoch()\n\t\t}\n\t\treturn 0, detourEpoch, true\n\t}\n\ts.access.RLock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, exists := s.owners[tag]; !exists || owner != detour {\n\t\t\ts.access.RUnlock()\n\t\t\treturn 0, 0, false\n\t\t}\n\t}\n\tclearSeq = s.clearSeq[tag]\n\t_, hasHistory := s.delayHistory[tag]\n\tdisabled := false\n\tif checker, has := detour.(interface{ CanURLTest() bool }); has && !checker.CanURLTest() {\n\t\tdisabled = true\n\t}\n\tif ep, has := detour.(interface{ URLTestEpoch() uint64 }); has {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\ts.access.RUnlock()\n\tif disabled {\n\t\tif hasHistory {\n\t\t\ts.clearIfDisabled(tag, clearSeq, detourEpoch, detour)\n\t\t}\n\t\treturn 0, 0, false\n\t}\n\treturn clearSeq, detourEpoch, true\n}\n\nfunc (s *HistoryStorage) CommitURLTestProbe(tag string, clearSeq uint64, detourEpoch uint64, detour adapter.Outbound, history *adapter.URLTestHistory, failed bool, notify bool) bool {\n\tif s == nil {\n\t\treturn false\n\t}\n\ts.access.Lock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, ok := s.owners[tag]; !ok || owner != detour {\n\t\t\ts.access.Unlock()\n\t\t\treturn false\n\t\t}\n\t}\n\tif checker, ok := detour.(interface{ CanURLTest() bool }); ok && !checker.CanURLTest() {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok && ep.URLTestEpoch() != detourEpoch {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif s.clearSeq[tag] != clearSeq {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif failed {\n\t\tnow := time.Now()\n\t\tif old, ok := s.delayHistory[tag]; ok && old != nil {\n\t\t\told.Delay = FailedDelay\n\t\t\told.Time = now\n\t\t} else {\n\t\t\ts.delayHistory[tag] = &adapter.URLTestHistory{Delay: FailedDelay, Time: now}\n\t\t}\n\t} else if history != nil {\n\t\tif old, ok := s.delayHistory[tag]; ok && old != nil {\n\t\t\told.Delay = history.Delay\n\t\t\told.Time = history.Time\n\t\t} else {\n\t\t\tcopied := *history\n\t\t\ts.delayHistory[tag] = &copied\n\t\t}\n\t}\n\ts.access.Unlock()\n\tif notify {\n\t\ts.notifyUpdated()\n\t}\n\treturn true\n}\n\nfunc (s *HistoryStorage) DeleteURLTestHistory(tag string) {\n",
            urltest_go,
        )
        old_notify = "func (s *HistoryStorage) NotifyUpdated() {\n\ts.access.RLock()\n\tdefer s.access.RUnlock()\n\ts.notifyUpdated()\n}\n"
        if old_notify in urltest_text:
            urltest_text = replace_once(
                urltest_text,
                old_notify,
                "func (s *HistoryStorage) NotifyUpdated() {\n\ts.notifyUpdated()\n}\n",
                urltest_go,
            )
        old_load = "\ts.access.RLock()\n\tdefer s.access.RUnlock()\n\treturn s.delayHistory[tag]\n"
        if old_load in urltest_text:
            urltest_text = replace_once(
                urltest_text,
                old_load,
                "\ts.access.RLock()\n\tdefer s.access.RUnlock()\n\thistory := s.delayHistory[tag]\n\tif history == nil {\n\t\treturn nil\n\t}\n\tsnapshot := *history\n\treturn &snapshot\n",
                urltest_go,
            )
        if not any("func (s *HistoryStorage) ReplaceURLTestHistory(" in p.read_text() for p in urltest_go.parent.glob("*.go")):
            urltest_text += (
                "\nfunc (s *HistoryStorage) ReplaceURLTestHistory(tag string, history adapter.URLTestHistory) {\n"
                "\tif s == nil {\n"
                "\t\treturn\n"
                "\t}\n"
                "\ts.access.Lock()\n"
                "\ts.delayHistory[tag] = &history\n"
                "\ts.access.Unlock()\n"
                "\ts.notifyUpdated()\n"
                "}\n"
            )
        urltest_go.write_text(urltest_text)

# Avoid nil-pointer panics in failover selection when history is cleared concurrently
group_modes_go = Path("protocol/group/h_urltest_modes.go")
if group_modes_go.is_file():
    modes_text = group_modes_go.read_text()
    if "currentHistory := g.historyOf(current, network)" not in modes_text:
        modes_text = replace_once(
            modes_text,
            "func (g *URLTestGroup) historyOf(detour adapter.Outbound, network string) *adapter.URLTestHistory {\n",
            "func (g *URLTestGroup) historyOf(detour adapter.Outbound, network string) *adapter.URLTestHistory {\n\tif _, target := realURLTestTarget(detour, network); !canURLTestDetour(target, network) {\n\t\treturn nil\n\t}\n",
            group_modes_go,
        )
        modes_text = replace_once(
            modes_text,
            "\t\tif current != nil && g.historyOf(current, network) != nil {\n\t\t\tif _, degraded := g.degraded.LoadAndDelete(network); degraded {\n\t\t\t\tif fastest := g.fastestByDelay(network); fastest != nil && fastest != current &&\n\t\t\t\t\tfloat64(g.historyOf(fastest, network).Delay)*degradeMoveRatio < float64(g.historyOf(current, network).Delay) {\n\t\t\t\t\treturn fastest, true\n\t\t\t\t}\n\t\t\t}\n\t\t\treturn current, true\n\t\t}\n",
            "\t\tif current != nil {\n\t\t\tif currentHistory := g.historyOf(current, network); currentHistory != nil {\n\t\t\t\tif _, degraded := g.degraded.LoadAndDelete(network); degraded {\n\t\t\t\t\tif fastest := g.fastestByDelay(network); fastest != nil && fastest != current {\n\t\t\t\t\t\tif fastestHistory := g.historyOf(fastest, network); fastestHistory != nil &&\n\t\t\t\t\t\t\tfloat64(fastestHistory.Delay)*degradeMoveRatio < float64(currentHistory.Delay) {\n\t\t\t\t\t\t\treturn fastest, true\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\treturn current, true\n\t\t\t}\n\t\t}\n",
            group_modes_go,
        )
        if "func (g *URLTestGroup) penaltyFailoverListen(" in modes_text:
            modes_text = replace_once(
                modes_text,
                "func (g *URLTestGroup) penaltyFailoverDial(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, dialErr error) (conn net.Conn, ok bool) {\n\tif !isPathDeadDialError(dialErr) {\n\t\treturn nil, false\n\t}\n\tg.history.DeleteURLTestHistory(RealTag(failed, network))\n\tg.penaltyAdd(failed.Tag())\n\tg.maybeForceRetest()\n\tfallback := g.fallbackFor(network, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback dial via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) || !E.IsClosedOrCanceled(err) { // not when the app canceled it\n\t\t\tg.history.DeleteURLTestHistory(RealTag(fallback, network))\n\t\t}\n\t\tif isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n",
                "func (g *URLTestGroup) penaltyFailoverDial(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, failedTag string, failedTarget adapter.Outbound, clearSeq uint64, detourEpoch uint64, dialErr error) (conn net.Conn, ok bool) {\n\tif !isPathDeadDialError(dialErr) {\n\t\treturn nil, false\n\t}\n\tif g.history.CommitURLTestProbe(failedTag, clearSeq, detourEpoch, failedTarget, nil, true, true) {\n\t\tg.penaltyAdd(failed.Tag())\n\t\tg.maybeForceRetest()\n\t}\n\tfallback := g.fallbackFor(network, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tfallbackTag, fallbackTarget := realURLTestTarget(fallback, network)\n\tfallbackClearSeq, fallbackEpoch := g.history.URLTestGeneration(fallbackTag, fallbackTarget)\n\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback dial via \", fallback.Tag()))\n\t\tcommitted := true\n\t\tif isPathDeadDialError(err) || !E.IsClosedOrCanceled(err) { // not when the app canceled it\n\t\t\tcommitted = g.history.CommitURLTestProbe(fallbackTag, fallbackClearSeq, fallbackEpoch, fallbackTarget, nil, true, true)\n\t\t}\n\t\tif committed && isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n",
                group_modes_go,
            )
            modes_text = replace_once(
                modes_text,
                "func (g *URLTestGroup) penaltyFailoverListen(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, listenErr error) (conn net.PacketConn, ok bool) {\n\tif !isPathDeadDialError(listenErr) {\n\t\treturn nil, false\n\t}\n\tg.history.DeleteURLTestHistory(RealTag(failed, N.NetworkUDP))\n\tg.penaltyAdd(failed.Tag())\n\tg.maybeForceRetest()\n\tfallback := g.fallbackFor(N.NetworkUDP, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tconn, err := fallback.ListenPacket(ctx, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback listen via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) {\n\t\t\tg.history.DeleteURLTestHistory(RealTag(fallback, N.NetworkUDP))\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n",
                "func (g *URLTestGroup) penaltyFailoverListen(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, failedTag string, failedTarget adapter.Outbound, clearSeq uint64, detourEpoch uint64, listenErr error) (conn net.PacketConn, ok bool) {\n\tif !isPathDeadDialError(listenErr) {\n\t\treturn nil, false\n\t}\n\tif g.history.CommitURLTestProbe(failedTag, clearSeq, detourEpoch, failedTarget, nil, true, true) {\n\t\tg.penaltyAdd(failed.Tag())\n\t\tg.maybeForceRetest()\n\t}\n\tfallback := g.fallbackFor(N.NetworkUDP, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tfallbackTag, fallbackTarget := realURLTestTarget(fallback, N.NetworkUDP)\n\tfallbackClearSeq, fallbackEpoch := g.history.URLTestGeneration(fallbackTag, fallbackTarget)\n\tconn, err := fallback.ListenPacket(ctx, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback listen via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) && g.history.CommitURLTestProbe(fallbackTag, fallbackClearSeq, fallbackEpoch, fallbackTarget, nil, true, true) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n",
                group_modes_go,
            )
        else:
            modes_text = replace_once(
                modes_text,
                '\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, "fallback dial via ", fallback.Tag()))\n\t\tg.history.DeleteURLTestHistory(fallback.Tag())\n\t\tif isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n',
                '\tfallbackTag, fallbackTarget := realURLTestTarget(fallback, network)\n\tfallbackClearSeq, fallbackEpoch := g.history.URLTestGeneration(fallbackTag, fallbackTarget)\n\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, "fallback dial via ", fallback.Tag()))\n\t\tif g.history.CommitURLTestProbe(fallbackTag, fallbackClearSeq, fallbackEpoch, fallbackTarget, nil, true, true) && isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n',
                group_modes_go,
            )
        group_modes_go.write_text(modes_text)

# Skip explicit URL-test group probes and reject in-flight results on endpoints without an active exit node
group_urltest_go = Path("protocol/group/urltest.go")
if group_urltest_go.is_file():
    group_urltest_text = group_urltest_go.read_text()
    if "func canURLTestDetour(" not in group_urltest_text:
        group_urltest_text = replace_once(
            group_urltest_text,
            "\tfor _, detour := range g.outbounds {\n\t\tif !common.Contains(detour.Network(), network) {\n\t\t\tcontinue\n\t\t}\n\t\thistory := g.history.LoadURLTestHistory(RealTag(detour, network))\n",
            "\tif minOutbound != nil && !canURLTestDetour(minOutbound, network) {\n\t\tminOutbound = nil\n\t\tminDelay = 0\n\t}\n\tfor _, detour := range g.outbounds {\n\t\tif !common.Contains(detour.Network(), network) || !canURLTestDetour(detour, network) {\n\t\t\tcontinue\n\t\t}\n\t\thistory := g.history.LoadURLTestHistory(RealTag(detour, network))\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\t\tdefault:\n\t\t\thistory := b.history.LoadURLTestHistory(tag)\n\t\t\tif !force && history != nil && time.Since(history.Time) < interval {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tb.checked[tag] = true\n\t\t\tb.batch.Go(tag, func() (any, error) {\n",
            "\t\tdefault:\n\t\t\tclearSeq, detourEpoch, ok := b.history.PrepareURLTestProbe(tag, detour)\n\t\t\tif !ok {\n\t\t\t\tb.checked[tag] = true\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\thistory := b.history.LoadURLTestHistory(tag)\n\t\t\tif !force && history != nil && time.Since(history.Time) < interval {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tb.checked[tag] = true\n\t\t\tb.batch.Go(tag, func() (any, error) {\n",
            group_urltest_go,
        )
        if "penaltyFailoverListen(" in group_urltest_text:
            group_urltest_text = replace_once(
                group_urltest_text,
                "\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverDial(ctx, network, destination, outbound, err); ok { //H: one more try through the best other member, before upstream's check: it moves the selection without closing live connections\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\ts.group.history.DeleteURLTestHistory(RealTag(outbound, N.NetworkName(network)))\n\t\ts.PerformUpdateCheck()\n\t}\n",
                "\toutboundTag, target := realURLTestTarget(outbound, network)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverDial(ctx, network, destination, outbound, outboundTag, target, clearSeq, detourEpoch, err); ok { //H: one more try through the best other member, before upstream's check: it moves the selection without closing live connections\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\tif s.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true) {\n\t\t\ts.PerformUpdateCheck()\n\t\t}\n\t}\n",
                group_urltest_go,
            )
            group_urltest_text = replace_once(
                group_urltest_text,
                "\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverListen(ctx, destination, outbound, err); ok { //H: as DialContext\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\ts.group.history.DeleteURLTestHistory(RealTag(outbound, N.NetworkUDP))\n\t\ts.PerformUpdateCheck()\n\t}\n",
                "\toutboundTag, target := realURLTestTarget(outbound, N.NetworkUDP)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverListen(ctx, destination, outbound, outboundTag, target, clearSeq, detourEpoch, err); ok { //H: as DialContext\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\tif s.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true) {\n\t\t\ts.PerformUpdateCheck()\n\t\t}\n\t}\n",
                group_urltest_go,
            )
        else:
            group_urltest_text = replace_once(
                group_urltest_text,
                "\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\ts.group.history.DeleteURLTestHistory(outbound.Tag())\n",
                "\toutboundTag, target := realURLTestTarget(outbound, network)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\ts.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true)\n",
                group_urltest_go,
            )
            group_urltest_text = replace_once(
                group_urltest_text,
                "\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\ts.group.history.DeleteURLTestHistory(outbound.Tag())\n",
                "\toutboundTag, target := realURLTestTarget(outbound, N.NetworkUDP)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\ts.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true)\n",
                group_urltest_go,
            )
        if "b.deleted = append(b.deleted, tag)" in group_urltest_text:
            group_urltest_text = replace_once(
                group_urltest_text,
                '\t\t\t\tif testResult.err != nil {\n\t\t\t\t\tif b.ctx.Err() != nil {\n\t\t\t\t\t\treturn nil, nil\n\t\t\t\t\t}\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)\n\t\t\t\t\tb.access.Lock()\n\t\t\t\t\tb.deleted = append(b.deleted, tag)\n\t\t\t\t\tb.access.Unlock()\n\t\t\t\t} else {\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")\n\t\t\t\t\tb.access.Lock()\n\t\t\t\t\tb.stored[tag] = &adapter.URLTestHistory{\n\t\t\t\t\t\tTime:  time.Now(),\n\t\t\t\t\t\tDelay: testResult.delay,\n\t\t\t\t\t}\n\t\t\t\t\tb.result[tag] = testResult.delay\n\t\t\t\t\tb.access.Unlock()\n\t\t\t\t}\n',
                '\t\t\t\tif testResult.err != nil {\n\t\t\t\t\tif b.ctx.Err() != nil {\n\t\t\t\t\t\treturn nil, nil\n\t\t\t\t\t}\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)\n\t\t\t\t\tb.history.CommitURLTestProbe(tag, clearSeq, detourEpoch, detour, nil, true, false)\n\t\t\t\t} else {\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")\n\t\t\t\t\tif b.history.CommitURLTestProbe(tag, clearSeq, detourEpoch, detour, &adapter.URLTestHistory{\n\t\t\t\t\t\tTime:  time.Now(),\n\t\t\t\t\t\tDelay: testResult.delay,\n\t\t\t\t\t}, false, false) {\n\t\t\t\t\t\tb.access.Lock()\n\t\t\t\t\t\tb.result[tag] = testResult.delay\n\t\t\t\t\t\tb.access.Unlock()\n\t\t\t\t\t}\n\t\t\t\t}\n',
                group_urltest_go,
            )
        else:
            group_urltest_text = replace_once(
                group_urltest_text,
                '\t\t\t\tif testResult.err != nil {\n\t\t\t\t\tif b.ctx.Err() != nil {\n\t\t\t\t\t\treturn nil, nil\n\t\t\t\t\t}\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)\n\t\t\t\t\tb.history.DeleteURLTestHistory(tag)\n\t\t\t\t} else {\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")\n\t\t\t\t\tb.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{\n\t\t\t\t\t\tTime:  time.Now(),\n\t\t\t\t\t\tDelay: testResult.delay,\n\t\t\t\t\t})\n\t\t\t\t\tb.access.Lock()\n\t\t\t\t\tb.result[tag] = testResult.delay\n\t\t\t\t\tb.access.Unlock()\n\t\t\t\t}\n',
                '\t\t\t\tif testResult.err != nil {\n\t\t\t\t\tif b.ctx.Err() != nil {\n\t\t\t\t\t\treturn nil, nil\n\t\t\t\t\t}\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)\n\t\t\t\t\tb.history.CommitURLTestProbe(tag, clearSeq, detourEpoch, detour, nil, true, true)\n\t\t\t\t} else {\n\t\t\t\t\tb.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")\n\t\t\t\t\tif b.history.CommitURLTestProbe(tag, clearSeq, detourEpoch, detour, &adapter.URLTestHistory{\n\t\t\t\t\t\tTime:  time.Now(),\n\t\t\t\t\t\tDelay: testResult.delay,\n\t\t\t\t\t}, false, true) {\n\t\t\t\t\t\tb.access.Lock()\n\t\t\t\t\t\tb.result[tag] = testResult.delay\n\t\t\t\t\t\tb.access.Unlock()\n\t\t\t\t\t}\n\t\t\t\t}\n',
                group_urltest_go,
            )
        group_urltest_text += (
            "\nfunc realURLTestTarget(detour adapter.Outbound, network string) (string, adapter.Outbound) {\n"
            "\tfor {\n"
            "\t\tgroup, isGroup := detour.(adapter.OutboundGroup)\n"
            "\t\tif !isGroup {\n"
            "\t\t\treturn detour.Tag(), detour\n"
            "\t\t}\n"
            "\t\tnext := group.Selected(network)\n"
            "\t\tif next == nil || next == detour {\n"
            "\t\t\treturn detour.Tag(), detour\n"
            "\t\t}\n"
            "\t\tdetour = next\n"
            "\t}\n"
            "}\n"
            "\nfunc canURLTestDetour(detour adapter.Outbound, network string) bool {\n"
            "\t_, target := realURLTestTarget(detour, network)\n"
            "\tif checker, ok := target.(interface{ CanURLTest() bool }); ok {\n"
            "\t\treturn checker.CanURLTest()\n"
            "\t}\n"
            "\treturn true\n"
            "}\n"
        )
        group_urltest_go.write_text(group_urltest_text)

# Skip public-internet monitoring URL tests on Tailscale endpoints without an active exit node
tailscale_endpoint_go = Path("protocol/tailscale/endpoint.go")
if tailscale_endpoint_go.is_file():
    endpoint_text = tailscale_endpoint_go.read_text()
    if "func (t *Endpoint) CanURLTest()" not in endpoint_text:
        endpoint_text = replace_once(
            endpoint_text,
            '\t"github.com/sagernet/sing-box/common/dialer"\n',
            '\t"github.com/sagernet/sing-box/common/dialer"\n\t"github.com/sagernet/sing-box/common/monitoring"\n',
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            "\tstarted             atomic.Bool\n\tsystemDialer        *dialer.DefaultDialer\n",
            "\tstarted             atomic.Bool\n\turlTestEpoch        atomic.Uint64\n\tsystemDialer        *dialer.DefaultDialer\n",
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            "\tgo t.watchState(scope.Context())\n\tt.started.Store(true)\n",
            '\tgo t.watchState(scope.Context())\n\tt.started.Store(true)\n\tif t.exitNode == "" && !t.CanURLTest() {\n\t\tt.notifyMonitoring()\n\t}\n',
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            "\tscope.Add(func() error {\n\t\tt.started.Store(false)\n\t\treturn nil\n\t})\n",
            "\tscope.Add(func() error {\n\t\tt.started.Store(false)\n\t\tt.urlTestEpoch.Add(1)\n\t\treturn nil\n\t})\n",
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            "\t_, err = t.server.ExportLocalBackend().EditPrefs(perfs)\n\treturn err\n}\n\nfunc (t *Endpoint) SetTailscaleExitNode(",
            "\t_, err = t.server.ExportLocalBackend().EditPrefs(perfs)\n\tif err == nil {\n\t\tt.notifyMonitoring()\n\t}\n\treturn err\n}\n\nfunc (t *Endpoint) SetTailscaleExitNode(",
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            '\t_, err := t.server.ExportLocalBackend().EditPrefs(perfs)\n\tif err != nil {\n\t\treturn E.Cause(err, "update prefs")\n\t}\n\treturn nil\n}\n\nfunc (t *Endpoint) Logout(',
            '\t_, err := t.server.ExportLocalBackend().EditPrefs(perfs)\n\tif err != nil {\n\t\treturn E.Cause(err, "update prefs")\n\t}\n\tt.notifyMonitoring()\n\treturn nil\n}\n\nfunc (t *Endpoint) Logout(',
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            '\terr := common.Must1(t.server.LocalClient()).Logout(ctx)\n\tif err != nil {\n\t\treturn E.Cause(err, "tailscale logout")\n\t}\n',
            '\terr := common.Must1(t.server.LocalClient()).Logout(ctx)\n\tif err != nil {\n\t\treturn E.Cause(err, "tailscale logout")\n\t}\n\tdefer t.notifyMonitoring()\n',
            tailscale_endpoint_go,
        )
        endpoint_text += (
            "\nfunc (t *Endpoint) CanURLTest() bool {\n"
            "\tlocalBackend := t.localBackend.Load()\n"
            "\tif localBackend == nil {\n"
            "\t\treturn false\n"
            "\t}\n"
            "\tprefs := localBackend.Prefs()\n"
            '\treturn prefs.Valid() && (prefs.ExitNodeID() != "" || prefs.ExitNodeIP().IsValid())\n'
            "}\n"
            "\nfunc (t *Endpoint) URLTestEpoch() uint64 {\n"
            "\treturn t.urlTestEpoch.Load()\n"
            "}\n"
            "\nfunc (t *Endpoint) notifyMonitoring() {\n"
            "\tt.urlTestEpoch.Add(1)\n"
            "\tif monitor := monitoring.Get(t.ctx); monitor != nil {\n"
            "\t\tmonitor.ResetURLTestFor(t)\n"
            "\t}\n"
            "}\n"
        )
        tailscale_endpoint_go.write_text(endpoint_text)

monitoring_registry_carry_go = Path("common/monitoring/h_registry_carry.go")
monitoring_registry_go = Path("common/monitoring/h_registry.go")
if monitoring_registry_carry_go.is_file():
    carry_text = monitoring_registry_carry_go.read_text()
    if "state.resetSeq = old.resetSeq" not in carry_text:
        carry_text = replace_once(
            carry_text,
            "func (state *outboundState) takeLocked(old *outboundState) {\n",
            "func (state *outboundState) takeLocked(old *outboundState) {\n\tstate.resetSeq = old.resetSeq\n\tstate.takeRunningTestLocked(old)\n",
            monitoring_registry_carry_go,
        )
        carry_text = replace_once(
            carry_text,
            "\t\tif state.tentative && !old.tentative || old.history.Time.After(state.history.Time) {\n",
            "\t\tif old.resetSeq > state.resetSeq || (old.resetSeq == state.resetSeq && (state.tentative && !old.tentative || old.history.Time.After(state.history.Time))) {\n",
            monitoring_registry_carry_go,
        )
        monitoring_registry_carry_go.write_text(carry_text)
elif monitoring_registry_go.is_file():
    registry_text = monitoring_registry_go.read_text()
    if "state.resetSeq = old.resetSeq" not in registry_text:
        registry_text = replace_once(
            registry_text,
            "\t\t\tif old.outbound == outbound {\n\t\t\t\tstate.invalid = old.invalid\n",
            "\t\t\tif old.outbound == outbound {\n\t\t\t\tstate.resetSeq = old.resetSeq\n\t\t\t\tstate.takeRunningTestLocked(old)\n\t\t\t\tstate.invalid = old.invalid\n",
            monitoring_registry_go,
        )
        monitoring_registry_go.write_text(registry_text)

if monitoring_registry_go.is_file():
    registry_text = monitoring_registry_go.read_text()
    if "state.resetSeq = old.resetSeq + 1" not in registry_text:
        if "\t\t\t} else {\n\t\t\t\tstate.history = old.history\n" in registry_text:
            registry_text = replace_once(
                registry_text,
                "\t\t\t} else {\n\t\t\t\tstate.history = old.history\n",
                "\t\t\t} else {\n\t\t\t\tstate.resetSeq = old.resetSeq + 1\n\t\t\t\tstate.history = old.history\n",
                monitoring_registry_go,
            )
        else:
            registry_text = replace_once(
                registry_text,
                "\t\t\t} else {\n\t\t\t\tstate.from_cache = state.history.Delay != 0\n",
                "\t\t\t} else {\n\t\t\t\tstate.resetSeq = old.resetSeq + 1\n\t\t\t\tstate.from_cache = state.history.Delay != 0\n",
                monitoring_registry_go,
            )
    if "m.resetAccess.Lock()" not in registry_text:
        if "carryLate(previous, registry)" in registry_text:
            registry_text = replace_once(
                registry_text,
                "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n\tcarryLate(previous, registry)\n",
                "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tm.resetAccess.Lock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\tm.resetAccess.Unlock()\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n\tcarryLate(previous, registry)\n\tclearedDisabled := m.purgeDisabledLocked(previous, registry)\n\tm.resetAccess.Unlock()\n\tif clearedDisabled {\n\t\tif notifier, ok := m.history.(interface{ NotifyUpdated() }); ok {\n\t\t\tnotifier.NotifyUpdated()\n\t\t}\n\t\tif m.cache != nil && m.cacheDirty.Load() {\n\t\t\t_ = m.saveHistory()\n\t\t}\n\t}\n",
                monitoring_registry_go,
            )
        else:
            registry_text = replace_once(
                registry_text,
                "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n",
                "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tm.resetAccess.Lock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\tm.resetAccess.Unlock()\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n\tclearedDisabled := m.purgeDisabledLocked(previous, registry)\n\tm.resetAccess.Unlock()\n\tif clearedDisabled {\n\t\tif notifier, ok := m.history.(interface{ NotifyUpdated() }); ok {\n\t\t\tnotifier.NotifyUpdated()\n\t\t}\n\t\tif m.cache != nil && m.cacheDirty.Load() {\n\t\t\t_ = m.saveHistory()\n\t\t}\n\t}\n",
                monitoring_registry_go,
            )
        monitoring_registry_go.write_text(registry_text)

monitoring_ipv6_go = Path("common/monitoring/h_ipv6.go")
if monitoring_ipv6_go.is_file():
    ipv6_text = monitoring_ipv6_go.read_text()
    if "m.resetAccess.RLock()" not in ipv6_text:
        ipv6_text = replace_once(
            ipv6_text,
            'func (m *OutboundMonitoring) ObserveIPv6(tag string, carried bool) {\n\treg := m.reg()\n\tif reg == nil || tag == "" {\n\t\treturn\n\t}\n\tleaf := m.ipv6Leaf(reg, tag)\n',
            'func (m *OutboundMonitoring) ObserveIPv6(tag string, carried bool) {\n\tm.resetAccess.RLock()\n\tdefer m.resetAccess.RUnlock()\n\treg := m.reg()\n\tif reg == nil || tag == "" {\n\t\treturn\n\t}\n\tleaf := m.ipv6Leaf(reg, tag)\n\tif state, ok := reg.outbounds[leaf]; ok && !canURLTest(state.outbound) {\n\t\treturn\n\t}\n',
            monitoring_ipv6_go,
        )
        monitoring_ipv6_go.write_text(ipv6_text)

monitoring_settle_go = Path("common/monitoring/h_settle.go")
if monitoring_settle_go.is_file():
    settle_text = monitoring_settle_go.read_text()
    if "resetSeq:    task.resetSeq," not in settle_text:
        settle_text = replace_once(
            settle_text,
            "\toutcome := testOutcome{\n\t\toutboundTag: task.outboundTag,\n",
            "\toutcome := testOutcome{\n\t\toutboundTag: task.outboundTag,\n\t\toutbound:    state.outbound,\n\t\tresetSeq:    task.resetSeq,\n",
            monitoring_settle_go,
        )
        settle_text = replace_once(
            settle_text,
            "func (m *OutboundMonitoring) applyInterim(task *testTask, state *outboundState, history adapter.URLTestHistory, tentative bool) {\n\tif task.settled.Load() {\n\t\treturn\n\t}\n\tstate.mu.Lock()\n",
            "func (m *OutboundMonitoring) applyInterim(task *testTask, state *outboundState, history adapter.URLTestHistory, tentative bool) {\n\tif task.settled.Load() {\n\t\treturn\n\t}\n\tm.resetAccess.RLock()\n\tresetLocked := true\n\tdefer func() {\n\t\tif resetLocked {\n\t\t\tm.resetAccess.RUnlock()\n\t\t}\n\t}()\n\tcurrent := m.getState(task.outboundTag)\n\tif current == nil || current.outbound != state.outbound || !canURLTest(current.outbound) {\n\t\treturn\n\t}\n\tstate = current\n\tstate.mu.Lock()\n\tif task.settled.Load() || task.resetSeq != state.resetSeq {\n\t\tstate.mu.Unlock()\n\t\treturn\n\t}\n",
            monitoring_settle_go,
        )
        settle_text = replace_once(
            settle_text,
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tm.emitGroupEvent(groupTags)\n",
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tresetLocked = false\n\tm.resetAccess.RUnlock()\n\tm.emitGroupEvent(groupTags)\n",
            monitoring_settle_go,
        )
        v5_interim_store = "\tif !tentative {\n\t\tm.history.StoreURLTestHistory(task.outboundTag, &state.history)\n\t}\n"
        if v5_interim_store in settle_text:
            settle_text = replace_once(
                settle_text,
                v5_interim_store,
                "\tif !tentative {\n\t\tm.storeHistory(task.outboundTag, state.history)\n\t}\n",
                monitoring_settle_go,
            )
        if "recorded := m.withCurrent(" in settle_text:
            settle_text = replace_once(
                settle_text,
                "\trecorded := m.withCurrent(state, func(current *outboundState) {\n\t\tif err != nil {\n\t\t\tcurrent.answeredConn.Store(false)\n\t\t}\n\t\tm.applyResult(outcome)\n\t})\n\tif !recorded { // a reload removed or replaced it: this is the old instance's result\n\t\tm.handResult(task, outcome)\n\t\treturn\n\t}\n",
                "\tapplied := false\n\trecorded := m.withCurrent(state, func(current *outboundState) {\n\t\tapplied = m.applyResult(outcome) != nil\n\t})\n\tif !recorded || !applied {\n\t\toutcome.history = adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}\n\t\toutcome.err = errNotRegistered\n\t\tm.handResult(task, outcome)\n\t\treturn\n\t}\n",
                monitoring_settle_go,
            )
        else:
            settle_text = replace_once(
                settle_text,
                "\tm.applyResult(outcome)\n\tm.keepTopNoted(task.outboundTag)\n",
                "\tif m.applyResult(outcome) == nil {\n\t\toutcome.history = adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}\n\t\toutcome.err = errNotRegistered\n\t\tm.handResult(task, outcome)\n\t\treturn\n\t}\n\tm.keepTopNoted(task.outboundTag)\n",
                monitoring_settle_go,
            )
        monitoring_settle_go.write_text(settle_text)

monitoring_join_go = Path("common/monitoring/h_join.go")
if monitoring_join_go.is_file():
    join_text = monitoring_join_go.read_text()
    if "state.testResetSeq != task.resetSeq" not in join_text:
        join_text = replace_once(
            join_text,
            'func (m *OutboundMonitoring) joinRunningTest(task *testTask, state *outboundState) {\n\tstate.mu.Lock()\n\tdone := state.testDone\n\tstate.mu.Unlock()\n\tm.logger.Info("MONITORING test ", task.outboundTag, ": ", task.reason, ": a test of it runs, taking its result")\n\tselect {\n\tcase <-m.ctx.Done():\n\t\treturn\n\tcase <-done:\n\t}\n\tstate.mu.Lock()\n\tif task.priority {\n\t\tstate.priorityQueued = false\n\t} else {\n\t\tstate.queued = false\n\t\tstate.enqueuedCycle = 0\n\t}\n\thistory := state.history\n\tstate.mu.Unlock()\n\tvar err error\n\tif history.Error != "" || history.Delay >= TimeoutDelay {\n\t\terr = errors.New(history.Error)\n\t}\n',
            'func (m *OutboundMonitoring) joinRunningTest(task *testTask, state *outboundState) {\n\tstate.mu.Lock()\n\tif task.resetSeq != state.resetSeq || (state.testing && state.testResetSeq != task.resetSeq) {\n\t\tstate.mu.Unlock()\n\t\tm.abandon(task, errNotRegistered)\n\t\treturn\n\t}\n\tdone := state.testDone\n\tstate.mu.Unlock()\n\tm.logger.Info("MONITORING test ", task.outboundTag, ": ", task.reason, ": a test of it runs, taking its result")\n\tif done != nil {\n\t\tselect {\n\t\tcase <-m.ctx.Done():\n\t\t\treturn\n\t\tcase <-done:\n\t\t}\n\t}\n\tcurrent := m.getState(task.outboundTag)\n\tif current == nil || current.outbound != state.outbound || !canURLTest(current.outbound) {\n\t\tm.abandon(task, errNotRegistered)\n\t\treturn\n\t}\n\tif current != state {\n\t\tstate.mu.Lock()\n\t\tif task.resetSeq == state.resetSeq {\n\t\t\tif task.priority {\n\t\t\t\tstate.priorityQueued = false\n\t\t\t} else {\n\t\t\t\tstate.queued = false\n\t\t\t\tstate.enqueuedCycle = 0\n\t\t\t}\n\t\t}\n\t\tstate.mu.Unlock()\n\t}\n\tcurrent.mu.Lock()\n\tif task.resetSeq != current.resetSeq {\n\t\tcurrent.mu.Unlock()\n\t\tm.abandon(task, errNotRegistered)\n\t\treturn\n\t}\n\tif task.priority {\n\t\tcurrent.priorityQueued = false\n\t} else {\n\t\tcurrent.queued = false\n\t\tcurrent.enqueuedCycle = 0\n\t}\n\thistory := current.history\n\tinvalid := current.invalid\n\tcurrent.mu.Unlock()\n\tvar err error\n\tif invalid || history.Error != "" || history.Delay == 0 || history.Delay >= TimeoutDelay {\n\t\tif history.Error != "" {\n\t\t\terr = errors.New(history.Error)\n\t\t} else {\n\t\t\terr = errNotRegistered\n\t\t}\n\t\tif history.Delay == 0 {\n\t\t\thistory.Delay = TimeoutDelay\n\t\t}\n\t}\n',
            monitoring_join_go,
        )
        monitoring_join_go.write_text(join_text)

monitoring_exit_ip_go = Path("common/monitoring/h_exit_ipinfo.go")
if monitoring_exit_ip_go.is_file():
    exit_ip_text = monitoring_exit_ip_go.read_text()
    if "learnIpInfoAt(" not in exit_ip_text:
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {\n\tif !due {\n\t\tm.learnServerIpInfo(tag, out, nil) // holds it on its own, before the test lets it go\n\t\thold()\n\t\treturn\n\t}\n\tif _, running := m.ipLookingUp.LoadOrStore(out.outbound, struct{}{}); running {\n\t\thold()\n\t\treturn // its end learns the server too\n\t}\n\tgo func() {\n\t\tdefer hold()\n\t\tinfo := m.lookUpExit(tag, out)\n\t\tm.ipLookingUp.Delete(out.outbound)\n\t\tif info != nil {\n\t\t\tm.recordExitIpInfo(tag, out, info)\n\t\t\tm.saveLateIpInfo()\n\t\t}\n\t\tif m.ctx.Err() != nil {\n\t\t\treturn\n\t\t}\n\t\t// a hot reload meanwhile replaced it: the server to learn is the new one's\n\t\tif state, registered := m.reg().outbounds[tag]; !registered || state.outbound != out.outbound {\n\t\t\treturn\n\t\t}\n\t\tm.learnServerIpInfo(tag, out, info) // the exit tells whether the server is it; held still\n\t}()\n}",
            "func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {\n\tout.mu.Lock()\n\tseq := out.resetSeq\n\tout.mu.Unlock()\n\tm.learnIpInfoAt(tag, out, seq, due, hold)\n}\n\nfunc (m *OutboundMonitoring) learnIpInfoAt(tag string, out *outboundState, seq uint64, due bool, hold func()) {\n\tif !due {\n\t\tm.learnServerIpInfoAt(tag, out, seq, nil) // holds it on its own, before the test lets it go\n\t\thold()\n\t\treturn\n\t}\n\tfor {\n\t\tprev, running := m.ipLookingUp.LoadOrStore(out.outbound, seq)\n\t\tif !running {\n\t\t\tbreak\n\t\t}\n\t\tif prevSeq, ok := prev.(uint64); ok && prevSeq >= seq {\n\t\t\thold()\n\t\t\treturn // its end learns the server too\n\t\t}\n\t\tif m.ipLookingUp.CompareAndSwap(out.outbound, prev, seq) {\n\t\t\tbreak\n\t\t}\n\t}\n\tgo func() {\n\t\tdefer hold()\n\t\tinfo := m.lookUpExitAt(tag, out, seq)\n\t\tm.ipLookingUp.CompareAndDelete(out.outbound, seq)\n\t\trecorded := false\n\t\tif info != nil {\n\t\t\trecorded = m.recordExitIpInfoAt(tag, out, seq, info)\n\t\t\tif recorded {\n\t\t\t\tm.saveLateIpInfo()\n\t\t\t}\n\t\t} else if state, registered := m.reg().outbounds[tag]; registered && state.outbound == out.outbound && canURLTest(state.outbound) {\n\t\t\tstate.mu.Lock()\n\t\t\trecorded = state.resetSeq == seq\n\t\t\tstate.mu.Unlock()\n\t\t}\n\t\tif m.ctx.Err() != nil || !recorded {\n\t\t\treturn\n\t\t}\n\t\tm.learnServerIpInfoAt(tag, out, seq, info) // the exit tells whether the server is it; held still\n\t}()\n}",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) lookUpExit(tag string, out *outboundState) *ipinfo.IpInfo {\n\tselect {\n\tcase m.ipLookups <- struct{}{}:\n\t\tdefer func() { <-m.ipLookups }()\n\tcase <-m.ctx.Done():\n\t\treturn nil\n\t}\n",
            "func (m *OutboundMonitoring) lookUpExit(tag string, out *outboundState) *ipinfo.IpInfo {\n\tout.mu.Lock()\n\tseq := out.resetSeq\n\tout.mu.Unlock()\n\treturn m.lookUpExitAt(tag, out, seq)\n}\n\nfunc (m *OutboundMonitoring) lookUpExitAt(tag string, out *outboundState, seq uint64) *ipinfo.IpInfo {\n\tisCurrent := func() bool {\n\t\tstate, registered := m.reg().outbounds[tag]\n\t\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil || !canURLTest(state.outbound) {\n\t\t\treturn false\n\t\t}\n\t\tstate.mu.Lock()\n\t\tsame := state.resetSeq == seq\n\t\tstate.mu.Unlock()\n\t\treturn same\n\t}\n\tif !isCurrent() {\n\t\treturn nil\n\t}\n\tselect {\n\tcase m.ipLookups <- struct{}{}:\n\t\tdefer func() { <-m.ipLookups }()\n\tcase <-m.ctx.Done():\n\t\treturn nil\n\t}\n\tif !isCurrent() {\n\t\treturn nil\n\t}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) recordExitIpInfo(tag string, out *outboundState, info *ipinfo.IpInfo) {\n\t// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and\n\t// what is written to the old one is lost\n\tstate, registered := m.reg().outbounds[tag]\n\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil {\n\t\treturn // removed or replaced meanwhile: the answer is about the old one's exit\n\t}\n\tstate.mu.Lock()\n",
            "func (m *OutboundMonitoring) recordExitIpInfo(tag string, out *outboundState, info *ipinfo.IpInfo) {\n\tstate, registered := m.reg().outbounds[tag]\n\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil {\n\t\treturn\n\t}\n\tstate.mu.Lock()\n\tseq := state.resetSeq\n\tstate.mu.Unlock()\n\tm.recordExitIpInfoAt(tag, out, seq, info)\n}\n\nfunc (m *OutboundMonitoring) recordExitIpInfoAt(tag string, out *outboundState, seq uint64, info *ipinfo.IpInfo) bool {\n\tm.resetAccess.RLock()\n\tresetLocked := true\n\tdefer func() {\n\t\tif resetLocked {\n\t\t\tm.resetAccess.RUnlock()\n\t\t}\n\t}()\n\t// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and\n\t// what is written to the old one is lost\n\tstate, registered := m.reg().outbounds[tag]\n\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil || !canURLTest(state.outbound) {\n\t\treturn false // removed or replaced meanwhile: the answer is about the old one's exit\n\t}\n\tstate.mu.Lock()\n\tif state.resetSeq != seq {\n\t\tstate.mu.Unlock()\n\t\treturn false\n\t}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tm.cacheDirty.Store(true)\n",
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tresetLocked = false\n\tm.resetAccess.RUnlock()\n\tm.cacheDirty.Store(true)\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "\tm.keepTopCountryLearned(tag, out.outbound, country)\n}\n",
            "\tm.keepTopCountryLearned(tag, out.outbound, country)\n\treturn true\n}\n",
            monitoring_exit_ip_go,
        )
        if "\tif m.cacheDirty.Swap(false) {\n\t\tm.saveHistory()\n\t}\n" in exit_ip_text:
            exit_ip_text = replace_once(
                exit_ip_text,
                "\tif m.cacheDirty.Swap(false) {\n\t\tm.saveHistory()\n\t}\n",
                "\tif m.cacheDirty.Load() {\n\t\tm.saveHistory()\n\t}\n",
                monitoring_exit_ip_go,
            )
        monitoring_exit_ip_go.write_text(exit_ip_text)

monitoring_keep_top_go = Path("common/monitoring/h_keep_top.go")
if monitoring_keep_top_go.is_file():
    keep_top_text = monitoring_keep_top_go.read_text()
    dirty_line = "\t\t\tm.cacheDirty.Store(false)\n\t\t\tk.saved = now\n\t\t\t_ = m.saveHistory()\n"
    if dirty_line in keep_top_text:
        keep_top_text = replace_once(
            keep_top_text,
            dirty_line,
            "\t\t\tk.saved = now\n\t\t\t_ = m.saveHistory()\n",
            monitoring_keep_top_go,
        )
        monitoring_keep_top_go.write_text(keep_top_text)

monitoring_failure_check_go = Path("common/monitoring/h_failure_check.go")
if monitoring_failure_check_go.is_file():
    failure_check_text = monitoring_failure_check_go.read_text()
    if "m.resetAccess.RLock()" not in failure_check_text:
        if "state.answeredConn.Store(true)" in failure_check_text:
            failure_check_text = replace_once(
                failure_check_text,
                'func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {\n\tif err == nil {\n\t\tif state := m.getState(outboundTag); state != nil && !state.answeredConn.Load() {\n\t\t\tstate.answeredConn.Store(true) // see asksAgain\n\t\t}\n\t}\n\tcheck := m.failureCheck.Load()\n\tif check == nil || outboundTag == "" {\n\t\treturn\n\t}\n\tif err == nil {\n\t\tm.answered.add(destination)\n\t\tif m.answersOnlyPing(destination) {\n\t\t\treturn // no more than its URL test says\n\t\t}\n\t\tif state := m.getState(outboundTag); state != nil && state.failedSites.Load() != nil {\n\t\t\tstate.failedSites.Store(nil)\n\t\t}\n\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n\t\t\tm.dialFailures.Delete(outboundTag)\n\t\t}\n\t\treturn\n\t}\n',
                'func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {\n\tif outboundTag == "" {\n\t\treturn\n\t}\n\tif err == nil {\n\t\tm.resetAccess.RLock()\n\t\tif state := m.getState(outboundTag); state != nil && canURLTest(state.outbound) && !state.answeredConn.Load() {\n\t\t\tstate.answeredConn.Store(true) // see asksAgain\n\t\t}\n\t\tm.resetAccess.RUnlock()\n\t}\n\tcheck := m.failureCheck.Load()\n\tif check == nil {\n\t\treturn\n\t}\n\tif err == nil {\n\t\tm.answered.add(destination)\n\t\tif m.answersOnlyPing(destination) {\n\t\t\treturn // no more than its URL test says\n\t\t}\n\t\tm.resetAccess.RLock()\n\t\tif state := m.getState(outboundTag); state != nil && canURLTest(state.outbound) {\n\t\t\tif state.failedSites.Load() != nil {\n\t\t\t\tstate.failedSites.Store(nil)\n\t\t\t}\n\t\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n\t\t\t\tm.dialFailures.Delete(outboundTag)\n\t\t\t}\n\t\t}\n\t\tm.resetAccess.RUnlock()\n\t\treturn\n\t}\n',
                monitoring_failure_check_go,
            )
            failure_check_text = replace_once(
                failure_check_text,
                "if state := m.getState(outboundTag); state != nil && state.outbound.Type() == C.TypeDirect {",
                "if state := m.getState(outboundTag); state != nil && (state.outbound.Type() == C.TypeDirect || !canURLTest(state.outbound)) {",
                monitoring_failure_check_go,
            )
            failure_check_text = replace_once(
                failure_check_text,
                '\tif m.Parked(outboundTag) || needProof && !comparable {\n\t\treturn\n\t}\n\tstate.mu.Lock()\n\tlast, fromCache := state.history, state.from_cache\n\tif state.tentative { // a staged test\'s early miss: the last result is the confirmed one\n\t\tlast, fromCache = state.confirmed, state.confirmed.IsFromCache\n\t}\n\tsince := time.Since(last.Time)\n\tswitch {\n\tcase !Worked(last.Delay, fromCache):\n\t\tstate.mu.Unlock()\n\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")\n\t\treturn\n\tcase state.testing:\n\t\tstate.mu.Unlock()\n\t\treturn // the running test tells\n\tcase time.Since(state.failureChecked) < check.minInterval:\n\t\tstate.mu.Unlock()\n\t\treturn\n\tcase since < check.minInterval && !needProof:\n\t\tif !comparable {\n\t\t\tstate.mu.Unlock()\n\t\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")\n\t\t\treturn\n\t\t}\n\t\tneedProof = true\n\t}\n\tstate.failureChecked = time.Now()\n\tif needProof {\n\t\tstate.mu.Unlock()\n',
                '\tif !canURLTest(state.outbound) || m.Parked(outboundTag) || needProof && !comparable {\n\t\treturn\n\t}\n\tm.resetAccess.RLock()\n\tif current := m.getState(outboundTag); current != state || !canURLTest(state.outbound) {\n\t\tm.resetAccess.RUnlock()\n\t\treturn\n\t}\n\tstate.mu.Lock()\n\tlast, fromCache := state.history, state.from_cache\n\tif state.tentative { // a staged test\'s early miss: the last result is the confirmed one\n\t\tlast, fromCache = state.confirmed, state.confirmed.IsFromCache\n\t}\n\tsince := time.Since(last.Time)\n\tswitch {\n\tcase !Worked(last.Delay, fromCache):\n\t\tstate.mu.Unlock()\n\t\tm.resetAccess.RUnlock()\n\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")\n\t\treturn\n\tcase state.testing:\n\t\tstate.mu.Unlock()\n\t\tm.resetAccess.RUnlock()\n\t\treturn // the running test tells\n\tcase time.Since(state.failureChecked) < check.minInterval:\n\t\tstate.mu.Unlock()\n\t\tm.resetAccess.RUnlock()\n\t\treturn\n\tcase since < check.minInterval && !needProof:\n\t\tif !comparable {\n\t\t\tstate.mu.Unlock()\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")\n\t\t\treturn\n\t\t}\n\t\tneedProof = true\n\t}\n\tstate.failureChecked = time.Now()\n\tif needProof {\n\t\tstate.mu.Unlock()\n\t\tm.resetAccess.RUnlock()\n',
                monitoring_failure_check_go,
            )
            failure_check_text = replace_once(
                failure_check_text,
                '\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tm.logger.Warn("MONITORING ", outboundTag, ": ", reason, ": unavailable for now, testing it")\n',
                '\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tm.resetAccess.RUnlock()\n\tm.logger.Warn("MONITORING ", outboundTag, ": ", reason, ": unavailable for now, testing it")\n',
                monitoring_failure_check_go,
            )
        else:
            failure_check_text = replace_once(
                failure_check_text,
                "\tif err == nil {\n\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n\t\t\tm.dialFailures.Delete(outboundTag)\n\t\t}\n\t\treturn\n\t}\n",
                "\tif err == nil {\n\t\tm.resetAccess.RLock()\n\t\tif state := m.getState(outboundTag); state != nil && canURLTest(state.outbound) {\n\t\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n\t\t\t\tm.dialFailures.Delete(outboundTag)\n\t\t\t}\n\t\t}\n\t\tm.resetAccess.RUnlock()\n\t\treturn\n\t}\n\tif state := m.getState(outboundTag); state != nil && !canURLTest(state.outbound) {\n\t\treturn\n\t}\n",
                monitoring_failure_check_go,
            )
            failure_check_text = replace_once(
                failure_check_text,
                "\tif m.Parked(outboundTag) {\n\t\treturn\n\t}\n",
                "\tif !canURLTest(state.outbound) || m.Parked(outboundTag) {\n\t\treturn\n\t}\n",
                monitoring_failure_check_go,
            )
        monitoring_failure_check_go.write_text(failure_check_text)

monitoring_server_ip_go = Path("common/monitoring/h_server_ipinfo.go")
if monitoring_server_ip_go.is_file():
    server_ip_text = monitoring_server_ip_go.read_text()
    if "func (m *OutboundMonitoring) learnServerIpInfoAt(" not in server_ip_text:
        server_ip_text = replace_once(
            server_ip_text,
            'func (m *OutboundMonitoring) learnServerIpInfo(tag string, out *outboundState, exit *ipinfo.IpInfo) {\n\tif adapter.ServerAddress(m.outboundManager, tag) == "" {\n',
            'func (m *OutboundMonitoring) learnServerIpInfo(tag string, out *outboundState, exit *ipinfo.IpInfo) {\n\tout.mu.Lock()\n\tseq := out.resetSeq\n\tout.mu.Unlock()\n\tm.learnServerIpInfoAt(tag, out, seq, exit)\n}\n\nfunc (m *OutboundMonitoring) learnServerIpInfoAt(tag string, out *outboundState, seq uint64, exit *ipinfo.IpInfo) {\n\tif !canURLTest(out.outbound) || adapter.ServerAddress(m.outboundManager, tag) == "" {\n',
            monitoring_server_ip_go,
        )
        server_ip_text = replace_once(
            server_ip_text,
            "\t\tstate, registered := m.reg().outbounds[tag]\n\t\tif !registered || state.outbound != out.outbound {\n\t\t\treturn // removed or replaced meanwhile: the answer is about the old one's server\n\t\t}\n\t\tstate.mu.Lock()\n",
            "\t\tm.resetAccess.RLock()\n\t\tresetLocked := true\n\t\tdefer func() {\n\t\t\tif resetLocked {\n\t\t\t\tm.resetAccess.RUnlock()\n\t\t\t}\n\t\t}()\n\t\tstate, registered := m.reg().outbounds[tag]\n\t\tif !registered || state.outbound != out.outbound || !canURLTest(state.outbound) {\n\t\t\treturn // removed or replaced meanwhile: the answer is about the old one's server\n\t\t}\n\t\tstate.mu.Lock()\n\t\tif state.resetSeq != seq {\n\t\t\tstate.mu.Unlock()\n\t\t\treturn\n\t\t}\n",
            monitoring_server_ip_go,
        )
        server_ip_text = replace_once(
            server_ip_text,
            "\t\tgroupTags := state.groupTags\n\t\tstate.mu.Unlock()\n\t\tm.cacheDirty.Store(true)\n",
            "\t\tgroupTags := state.groupTags\n\t\tstate.mu.Unlock()\n\t\tresetLocked = false\n\t\tm.resetAccess.RUnlock()\n\t\tm.cacheDirty.Store(true)\n",
            monitoring_server_ip_go,
        )
        monitoring_server_ip_go.write_text(server_ip_text)

monitoring_transfer_go = Path("common/monitoring/h_transfer.go")
if monitoring_transfer_go.is_file():
    transfer_text = monitoring_transfer_go.read_text()
    if "func (m *OutboundMonitoring) transferOfAt(" not in transfer_text:
        transfer_text = replace_once(
            transfer_text,
            "\tresults := make([]transferResult, len(tags))\n\ttook := make([]time.Duration, len(tags))       // how long the transfers of a candidate that passed took\n\tthrough := make([]adapter.Outbound, len(tags)) // the instances checked: a reload may replace one meanwhile\n",
            "\tresults := make([]transferResult, len(tags))\n\ttook := make([]time.Duration, len(tags))       // how long the transfers of a candidate that passed took\n\tthrough := make([]adapter.Outbound, len(tags)) // the instances checked: a reload may replace one meanwhile\n\tseqs := make([]uint64, len(tags))\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\t\t\tresults[i], took[i], through[i] = m.transferOf(tag, plan)\n",
            "\t\t\tresults[i], took[i], through[i], seqs[i] = m.transferOfAt(tag, plan)\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\t\tm.setTransfer(tag, transfer, transferTime, through[i])\n",
            "\t\tm.setTransferAt(tag, transfer, transferTime, through[i], seqs[i], true)\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "func (m *OutboundMonitoring) transferCandidate(reg *monitoringRegistry, tag string) (uint16, bool) {\n\tstate, ok := reg.outbounds[tag]\n\tif !ok {\n\t\treturn 0, false\n\t}\n",
            "func (m *OutboundMonitoring) transferCandidate(reg *monitoringRegistry, tag string) (uint16, bool) {\n\tstate, ok := reg.outbounds[tag]\n\tif !ok || !canURLTest(state.outbound) {\n\t\treturn 0, false\n\t}\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "func (m *OutboundMonitoring) transferOf(tag string, plan *transferPlan) (transferResult, time.Duration, adapter.Outbound) {\n\tstate := m.getState(tag)\n\tif state == nil {\n\t\treturn transferUnknown, 0, nil\n\t}\n",
            "func (m *OutboundMonitoring) transferOf(tag string, plan *transferPlan) (transferResult, time.Duration, adapter.Outbound) {\n\tresult, took, through, _ := m.transferOfAt(tag, plan)\n\treturn result, took, through\n}\n\nfunc (m *OutboundMonitoring) transferOfAt(tag string, plan *transferPlan) (transferResult, time.Duration, adapter.Outbound, uint64) {\n\tstate := m.getState(tag)\n\tif state == nil || !canURLTest(state.outbound) {\n\t\treturn transferUnknown, 0, nil, 0\n\t}\n\tstate.mu.Lock()\n\tseq := state.resetSeq\n\tstate.mu.Unlock()\n\tisCurrent := func() bool {\n\t\tcurrent := m.getState(tag)\n\t\tif current == nil || current.outbound != state.outbound || m.ctx.Err() != nil || !canURLTest(current.outbound) {\n\t\t\treturn false\n\t\t}\n\t\tcurrent.mu.Lock()\n\t\tsame := current.resetSeq == seq\n\t\tcurrent.mu.Unlock()\n\t\treturn same\n\t}\n\tif !isCurrent() {\n\t\treturn transferUnknown, 0, nil, 0\n\t}\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\tfor _, endpoint := range plan.endpoints {\n\t\tctx, cancel := context.WithTimeout(m.ctx, timeout)\n",
            "\tfor _, endpoint := range plan.endpoints {\n\t\tif !isCurrent() {\n\t\t\treturn transferUnknown, 0, nil, 0\n\t\t}\n\t\tctx, cancel := context.WithTimeout(m.ctx, timeout)\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            '\t\tif err == nil {\n\t\t\tm.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " passed in ", took)\n\t\t\treturn transferPassed, took, state.outbound\n\t\t}\n',
            '\t\tif err == nil {\n\t\t\tm.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " passed in ", took)\n\t\t\treturn transferPassed, took, state.outbound, seq\n\t\t}\n',
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\treturn result, 0, state.outbound\n}\n",
            "\treturn result, 0, state.outbound, seq\n}\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "func (m *OutboundMonitoring) setTransfer(tag string, transfer *bool, transferTime uint32, through adapter.Outbound) {\n\tstate := m.getState(tag)\n\tif state == nil || (through != nil && state.outbound != through) {\n\t\treturn\n\t}\n\tstate.mu.Lock()\n",
            "func (m *OutboundMonitoring) setTransfer(tag string, transfer *bool, transferTime uint32, through adapter.Outbound) {\n\tm.setTransferAt(tag, transfer, transferTime, through, 0, false)\n}\n\nfunc (m *OutboundMonitoring) setTransferAt(tag string, transfer *bool, transferTime uint32, through adapter.Outbound, seq uint64, checkSeq bool) {\n\tm.resetAccess.RLock()\n\tresetLocked := true\n\tdefer func() {\n\t\tif resetLocked {\n\t\t\tm.resetAccess.RUnlock()\n\t\t}\n\t}()\n\tstate := m.getState(tag)\n\tif state == nil || (through != nil && (state.outbound != through || !canURLTest(state.outbound))) {\n\t\treturn\n\t}\n\tstate.mu.Lock()\n\tif checkSeq && state.resetSeq != seq {\n\t\tstate.mu.Unlock()\n\t\treturn\n\t}\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tif transfer != nil && !*transfer {\n",
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tresetLocked = false\n\tm.resetAccess.RUnlock()\n\tif transfer != nil && !*transfer {\n",
            monitoring_transfer_go,
        )
        monitoring_transfer_go.write_text(transfer_text)

monitoring_failure_proof_go = Path("common/monitoring/h_failure_proof.go")
if monitoring_failure_proof_go.is_file():
    failure_proof_text = monitoring_failure_proof_go.read_text()
    if "storeFailedSites := func(" not in failure_proof_text:
        failure_proof_text = replace_once(
            failure_proof_text,
            "func (m *OutboundMonitoring) carriesSites(state *outboundState, history adapter.URLTestHistory, sites []string, needProof bool) (adapter.URLTestHistory, error) {\n",
            "func (m *OutboundMonitoring) carriesSites(state *outboundState, history adapter.URLTestHistory, sites []string, needProof bool) (adapter.URLTestHistory, error) {\n\tstate.mu.Lock()\n\tseq := state.resetSeq\n\tif state.testing {\n\t\tseq = state.testResetSeq\n\t}\n\tstate.mu.Unlock()\n\treturn m.carriesSitesAt(nil, state, seq, history, sites, needProof)\n}\n\nfunc (m *OutboundMonitoring) carriesSitesAt(task *testTask, state *outboundState, seq uint64, history adapter.URLTestHistory, sites []string, needProof bool) (adapter.URLTestHistory, error) {\n\tif task != nil && task.settled.Load() {\n\t\treturn adapter.URLTestHistory{Time: history.Time, Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tm.resetAccess.RLock()\n\tcurrent := m.getState(state.outbound.Tag())\n\tvalid := current != nil && current.outbound == state.outbound && canURLTest(current.outbound)\n\tif valid {\n\t\tcurrent.mu.Lock()\n\t\tvalid = (task == nil || !task.settled.Load()) && current.resetSeq == seq\n\t\tcurrent.mu.Unlock()\n\t}\n\tm.resetAccess.RUnlock()\n\tif !valid {\n\t\treturn adapter.URLTestHistory{Time: history.Time, Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tstoreFailedSites := func(value *[]string) {\n\t\tif task != nil && task.settled.Load() {\n\t\t\treturn\n\t\t}\n\t\tm.resetAccess.RLock()\n\t\tdefer m.resetAccess.RUnlock()\n\t\tcurrent := m.getState(state.outbound.Tag())\n\t\tif current == nil || current.outbound != state.outbound || !canURLTest(current.outbound) {\n\t\t\treturn\n\t\t}\n\t\tcurrent.mu.Lock()\n\t\tif (task == nil || !task.settled.Load()) && current.resetSeq == seq {\n\t\t\tcurrent.failedSites.Store(value)\n\t\t}\n\t\tcurrent.mu.Unlock()\n\t}\n",
            monitoring_failure_proof_go,
        )
        failure_proof_text = replace_once(
            failure_proof_text,
            '\tif err != nil {\n\t\tm.withCurrent(state, func(current *outboundState) { current.failedSites.Store(&sites) })\n\t\tm.logger.Warn("MONITORING result ", state.outbound.Tag(), ": failed: ", err)\n\t\treturn failed, err\n\t}\n\tm.withCurrent(state, func(current *outboundState) { current.failedSites.Store(nil) })\n',
            '\tif err != nil {\n\t\tstoreFailedSites(&sites)\n\t\tm.logger.Warn("MONITORING result ", state.outbound.Tag(), ": failed: ", err)\n\t\treturn failed, err\n\t}\n\tstoreFailedSites(nil)\n',
            monitoring_failure_proof_go,
        )
        failure_proof_text = replace_once(
            failure_proof_text,
            'func (m *OutboundMonitoring) dropCheck(task *testTask, state *outboundState) {\n\tm.logger.Info("MONITORING ", task.outboundTag, ": failed its test, as the others did: the network\'s, kept")\n\tm.withCurrent(state, func(current *outboundState) {\n\t\tcurrent.mu.Lock()\n\t\tcurrent.priorityQueued = false\n\t\tif current.tentative { // the miss before its second test (missedOnce)\n\t\t\tcurrent.history = current.confirmed\n\t\t\tcurrent.history.IsFromCache = false\n\t\t\tcurrent.tentative = false\n\t\t}\n\t\tgroupTags := current.groupTags\n\t\tcurrent.mu.Unlock()\n\t\tm.emitGroupEvent(groupTags)\n\t})\n\tm.abandon(task, errNothingProved)\n}\n',
            'func (m *OutboundMonitoring) dropCheck(task *testTask, state *outboundState) {\n\tif task.settled.Load() {\n\t\treturn\n\t}\n\tm.logger.Info("MONITORING ", task.outboundTag, ": failed its test, as the others did: the network\'s, kept")\n\tvar groupTags []string\n\tm.resetAccess.RLock()\n\tif current := m.getState(task.outboundTag); current != nil && current.outbound == state.outbound && canURLTest(current.outbound) {\n\t\tcurrent.mu.Lock()\n\t\tif !task.settled.Load() && task.resetSeq == current.resetSeq {\n\t\t\tcurrent.priorityQueued = false\n\t\t\tif current.tentative { // the miss before its second test (missedOnce)\n\t\t\t\tcurrent.history = current.confirmed\n\t\t\t\tcurrent.history.IsFromCache = false\n\t\t\t\tcurrent.tentative = false\n\t\t\t}\n\t\t\tgroupTags = current.groupTags\n\t\t}\n\t\tcurrent.mu.Unlock()\n\t}\n\tm.resetAccess.RUnlock()\n\tif len(groupTags) > 0 {\n\t\tm.emitGroupEvent(groupTags)\n\t}\n\tm.abandon(task, errNothingProved)\n}\n',
            monitoring_failure_proof_go,
        )
        monitoring_failure_proof_go.write_text(failure_proof_text)

outbound_monitoring_go = Path("common/monitoring/outbound_monitoring.go")
if outbound_monitoring_go.is_file():
    monitoring_text = outbound_monitoring_go.read_text()
    if "func canURLTest(" not in monitoring_text:
        monitoring_text = replace_once(
            monitoring_text,
            "type testTask struct {\n",
            "type testTask struct {\n\tresetSeq    uint64\n\thasResetSeq bool\n\texpected    adapter.Outbound\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tregistry     atomic.Pointer[monitoringRegistry]\n\treloadAccess sync.Mutex\n",
            "\tregistry     atomic.Pointer[monitoringRegistry]\n\treloadAccess sync.Mutex\n\tresetAccess  sync.RWMutex\n\tsaveAccess   sync.Mutex\n\tresetGen     atomic.Uint64\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "type testOutcome struct {\n",
            "type testOutcome struct {\n\toutbound    adapter.Outbound\n\tresetSeq    uint64\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tenqueuedCycle  uint64\n",
            "\tenqueuedCycle  uint64\n\tresetSeq       uint64\n\ttestResetSeq   uint64\n\tprevState      *outboundState\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            '\t\tm.registry.Store(registry)\n\t\tm.logger.Info("registered ", len(registry.outbounds), " outbounds for monitoring")\n',
            '\t\tm.registry.Store(registry)\n\t\tm.syncHistoryOwners(registry)\n\t\tm.logger.Info("registered ", len(registry.outbounds), " outbounds for monitoring")\n',
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tstate.mu.Lock()\n\this := state.history\n\this.IsFromCache = state.from_cache\n\tstate.mu.Unlock()\n\treturn &his\n",
            "\tif !canURLTest(state.outbound) {\n\t\treturn &adapter.URLTestHistory{}\n\t}\n\tstate.mu.Lock()\n\this := state.history\n\this.IsFromCache = state.from_cache\n\tstate.mu.Unlock()\n\treturn &his\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            '\t\tstate := m.getState(outboundTag)\n\t\tif state == nil {\n\t\t\treturn errors.New("outbound not registered")\n\t\t}\n',
            '\t\tstate := m.getState(outboundTag)\n\t\tif state == nil {\n\t\t\treturn errors.New("outbound not registered")\n\t\t}\n\t\tif !canURLTest(state.outbound) {\n\t\t\treturn nil\n\t\t}\n',
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            'func (m *OutboundMonitoring) InvalidateTest(outboundTag string) error {\n\tstate := m.getState(outboundTag)\n\tif state == nil {\n\t\treturn errors.New("outbound not registered")\n\t}\n',
            'func (m *OutboundMonitoring) InvalidateTest(outboundTag string) error {\n\tstate := m.getState(outboundTag)\n\tif state == nil {\n\t\treturn errors.New("outbound not registered")\n\t}\n\tif !canURLTest(state.outbound) {\n\t\treturn nil\n\t}\n',
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tstate := m.reg().outbounds[task.outboundTag]\n\tif state == nil {\n\t\tm.abandon(task, errNotRegistered) //H: a reload removed it while it was queued; see abandon\n\t\treturn\n\t}\n\n\tstate.mu.Lock()\n\tif state.testing { //H: a test of it runs: its result is this one's, see joinRunningTest\n\t\tstate.mu.Unlock()\n\t\tif task.priority {\n\t\t\tm.joinRunningTest(task, state)\n\t\t} else {\n\t\t\tgo m.joinRunningTest(task, state) // the worker is not held for the running test\n\t\t}\n\t\treturn\n\t}\n\tstate.testing = true\n\tstate.testDone = make(chan struct{}) //H\n\tstate.mu.Unlock()\n",
            "\tvar state *outboundState\n\tfor {\n\t\tm.resetAccess.RLock()\n\t\tstate = m.reg().outbounds[task.outboundTag]\n\t\tif state == nil {\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tm.abandon(task, errNotRegistered) //H: a reload removed it while it was queued; see abandon\n\t\t\treturn\n\t\t}\n\t\tcanTest := canURLTest(state.outbound)\n\t\tstate.mu.Lock()\n\t\tif !canTest || task.resetSeq != state.resetSeq || (task.expected != nil && state.outbound != task.expected) {\n\t\t\tif task.resetSeq == state.resetSeq && (task.expected == nil || state.outbound == task.expected) {\n\t\t\t\tif task.priority {\n\t\t\t\t\tstate.priorityQueued = false\n\t\t\t\t} else {\n\t\t\t\t\tstate.queued = false\n\t\t\t\t\tstate.enqueuedCycle = 0\n\t\t\t\t}\n\t\t\t}\n\t\t\tstate.mu.Unlock()\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tm.abandon(task, errNotRegistered)\n\t\t\treturn\n\t\t}\n\t\tprev := state.prevState\n\t\tif prev != nil {\n\t\t\tstate.mu.Unlock()\n\t\t\tprev.mu.Lock()\n\t\t\tvar prevDone chan struct{}\n\t\t\tvar sameSeq bool\n\t\t\tif prev.testing {\n\t\t\t\tprevDone = prev.testDone\n\t\t\t\tsameSeq = prev.testResetSeq == task.resetSeq\n\t\t\t}\n\t\t\tprev.mu.Unlock()\n\t\t\tif prevDone == nil {\n\t\t\t\tstate.mu.Lock()\n\t\t\t\tif state.prevState == prev {\n\t\t\t\t\tstate.prevState = nil\n\t\t\t\t}\n\t\t\t\tstate.mu.Unlock()\n\t\t\t\tm.resetAccess.RUnlock()\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tif sameSeq {\n\t\t\t\tif task.priority {\n\t\t\t\t\tm.joinRunningTest(task, prev)\n\t\t\t\t} else {\n\t\t\t\t\tgo m.joinRunningTest(task, prev)\n\t\t\t\t}\n\t\t\t\treturn\n\t\t\t}\n\t\t\tselect {\n\t\t\tcase <-m.ctx.Done():\n\t\t\t\treturn\n\t\t\tcase <-prevDone:\n\t\t\t}\n\t\t\tcontinue\n\t\t}\n\t\tif !state.testing {\n\t\t\tstate.testing = true\n\t\t\tstate.testResetSeq = task.resetSeq\n\t\t\tstate.testDone = make(chan struct{}) //H\n\t\t\tstate.mu.Unlock()\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tbreak\n\t\t}\n\t\tif state.testResetSeq == task.resetSeq {\n\t\t\tstate.mu.Unlock()\n\t\t\tm.resetAccess.RUnlock()\n\t\t\tif task.priority {\n\t\t\t\tm.joinRunningTest(task, state)\n\t\t\t} else {\n\t\t\t\tgo m.joinRunningTest(task, state) // the worker is not held for the running test\n\t\t\t}\n\t\t\treturn\n\t\t}\n\t\tdone := state.testDone\n\t\tstate.mu.Unlock()\n\t\tm.resetAccess.RUnlock()\n\t\tselect {\n\t\tcase <-m.ctx.Done():\n\t\t\treturn\n\t\tcase <-done:\n\t\t}\n\t}\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\t\t\tstate.mu.Lock()\n\t\t\ttask.waits++ //H\n\t\t\ttask.cycleID++\n\t\t\tstate.priorityQueued = false // H: the retry queues it again; left set, every URL test of it was dropped\n\t\t\tstate.mu.Unlock()\n",
            "\t\t\tcurrent := m.getState(task.outboundTag)\n\t\t\tif current == nil || current.outbound != state.outbound || !canURLTest(current.outbound) {\n\t\t\t\tm.abandon(task, errNotRegistered)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tif current != state {\n\t\t\t\tstate.mu.Lock()\n\t\t\t\tif task.resetSeq == state.resetSeq {\n\t\t\t\t\tstate.priorityQueued = false\n\t\t\t\t}\n\t\t\t\tstate.mu.Unlock()\n\t\t\t}\n\t\t\tcurrent.mu.Lock()\n\t\t\tif task.resetSeq != current.resetSeq {\n\t\t\t\tcurrent.mu.Unlock()\n\t\t\t\tm.abandon(task, errNotRegistered)\n\t\t\t\treturn\n\t\t\t}\n\t\t\ttask.waits++ //H\n\t\t\ttask.cycleID++\n\t\t\tcurrent.priorityQueued = false // H: the retry queues it again; left set, every URL test of it was dropped\n\t\t\tcurrent.mu.Unlock()\n",
            outbound_monitoring_go,
        )
        if "pingOnly bool)" in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                "delay, err := m.tester(m.ctx, task.outboundTag, interim, task.staged, worked, task.pingOnly)",
                "delay, err := m.testerAt(state, task.resetSeq, true, m.ctx, task.outboundTag, interim, task.staged, worked, task.pingOnly)",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                "delay, err = m.tester(m.ctx, task.outboundTag, interim, task.staged, worked, task.pingOnly)",
                "delay, err = m.testerAt(state, task.resetSeq, true, m.ctx, task.outboundTag, interim, task.staged, worked, task.pingOnly)",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                'func (m *OutboundMonitoring) tester(parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool, pingOnly bool) (adapter.URLTestHistory, error) { //H: pingOnly\n\tout, ok := m.reg().outbounds[tag]\n\tif !ok {\n\t\treturn adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")\n\t}\n',
                'func (m *OutboundMonitoring) tester(parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool, pingOnly bool) (adapter.URLTestHistory, error) { //H: pingOnly\n\treturn m.testerAt(nil, 0, false, parent, tag, interim, staged, worked, pingOnly)\n}\n\nfunc (m *OutboundMonitoring) testerAt(expected *outboundState, expectedSeq uint64, hasSeq bool, parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool, pingOnly bool) (adapter.URLTestHistory, error) {\n\tout, ok := m.reg().outbounds[tag]\n\tif !ok || !canURLTest(out.outbound) || (expected != nil && out.outbound != expected.outbound) {\n\t\treturn adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")\n\t}\n\tout.mu.Lock()\n\tseq := expectedSeq\n\tif !hasSeq {\n\t\tseq = out.resetSeq\n\t\tif out.testing {\n\t\t\tseq = out.testResetSeq\n\t\t}\n\t}\n\tstale := out.resetSeq != seq\n\tout.mu.Unlock()\n\tif stale {\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n',
                outbound_monitoring_go,
            )
        else:
            monitoring_text = replace_once(
                monitoring_text,
                "delay, err := m.tester(m.ctx, task.outboundTag, interim, task.staged, worked)",
                "delay, err := m.testerAt(state, task.resetSeq, true, m.ctx, task.outboundTag, interim, task.staged, worked)",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                "delay, err = m.tester(m.ctx, task.outboundTag, interim, task.staged, worked)",
                "delay, err = m.testerAt(state, task.resetSeq, true, m.ctx, task.outboundTag, interim, task.staged, worked)",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                'func (m *OutboundMonitoring) tester(parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool) (adapter.URLTestHistory, error) {\n\tout, ok := m.reg().outbounds[tag]\n\tif !ok {\n\t\treturn adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")\n\t}\n',
                'func (m *OutboundMonitoring) tester(parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool) (adapter.URLTestHistory, error) {\n\treturn m.testerAt(nil, 0, false, parent, tag, interim, staged, worked)\n}\n\nfunc (m *OutboundMonitoring) testerAt(expected *outboundState, expectedSeq uint64, hasSeq bool, parent context.Context, tag string, interim func(adapter.URLTestHistory, bool), staged bool, worked bool) (adapter.URLTestHistory, error) {\n\tout, ok := m.reg().outbounds[tag]\n\tif !ok || !canURLTest(out.outbound) || (expected != nil && out.outbound != expected.outbound) {\n\t\treturn adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")\n\t}\n\tout.mu.Lock()\n\tseq := expectedSeq\n\tif !hasSeq {\n\t\tseq = out.resetSeq\n\t\tif out.testing {\n\t\t\tseq = out.testResetSeq\n\t\t}\n\t}\n\tstale := out.resetSeq != seq\n\tout.mu.Unlock()\n\tif stale {\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n',
                outbound_monitoring_go,
            )
        monitoring_text = replace_once(
            monitoring_text,
            "\tstate, ok := m.reg().outbounds[task.outboundTag]\n\tif !ok {\n\t\treturn false\n\t}\n\tstate.mu.Lock()\n\tdefer state.mu.Unlock()\n\n\tif task.priority {\n",
            "\tm.resetAccess.RLock()\n\tdefer m.resetAccess.RUnlock()\n\tstate, ok := m.reg().outbounds[task.outboundTag]\n\tif !ok || !canURLTest(state.outbound) {\n\t\treturn false\n\t}\n\tstate.mu.Lock()\n\tdefer state.mu.Unlock()\n\tif task.hasResetSeq {\n\t\tif task.resetSeq != state.resetSeq || (task.expected != nil && state.outbound != task.expected) {\n\t\t\treturn false\n\t\t}\n\t} else {\n\t\ttask.resetSeq = state.resetSeq\n\t\ttask.expected = state.outbound\n\t\ttask.hasResetSeq = true\n\t}\n\n\tif task.priority {\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tstate, ok := m.reg().outbounds[outcome.outboundTag]\n\tif !ok {\n\t\treturn nil\n\t}\n\tstate.mu.Lock()\n\tdefer state.mu.Unlock()\n\n\tstate.queued = false\n",
            "\tm.resetAccess.RLock()\n\tdefer m.resetAccess.RUnlock()\n\tstate, ok := m.reg().outbounds[outcome.outboundTag]\n\tif !ok || (outcome.outbound != nil && state.outbound != outcome.outbound) {\n\t\treturn nil\n\t}\n\tcanTest := canURLTest(state.outbound)\n\tstate.mu.Lock()\n\tdefer state.mu.Unlock()\n\tif outcome.resetSeq != state.resetSeq {\n\t\treturn nil\n\t}\n\tif !canTest {\n\t\tstate.queued = false\n\t\tstate.priorityQueued = false\n\t\tstate.enqueuedCycle = 0\n\t\treturn nil\n\t}\n\n\tstate.queued = false\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\t\tif !isGroup {\n\t\t\treturn adapter.IsReady(state.outbound) && state.tested()\n\t\t}\n",
            "\t\tif !isGroup {\n\t\t\treturn adapter.IsReady(state.outbound) && (!canURLTest(state.outbound) || state.tested())\n\t\t}\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\t\t\tfor member := range grp.outbounds {\n\t\t\t\tif memberState, ok := reg.outbounds[member]; ok && memberState.tested() {\n\t\t\t\t\treturn true\n\t\t\t\t}\n\t\t\t}\n",
            "\t\t\tfor member := range grp.outbounds {\n\t\t\t\tif memberState, ok := reg.outbounds[member]; ok && (memberState.tested() || (!canURLTest(memberState.outbound) && adapter.IsReady(memberState.outbound))) {\n\t\t\t\t\treturn true\n\t\t\t\t}\n\t\t\t}\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "func (m *OutboundMonitoring) saveHistory() error {\n\tif m.cache == nil {\n\t\treturn nil\n\t}\n\thistory := &History{\n\t\tOutboundData: make(map[string]*adapter.URLTestHistory),\n\t}\n\tfor tag, state := range m.reg().outbounds {\n\t\tstate.mu.Lock()\n\t\th := state.history\n\t\tstate.mu.Unlock()\n\t\thistory.OutboundData[tag] = &h\n\t}\n\tcontent, err := json.Marshal(history)\n\tif err != nil {\n\t\tm.logger.Error(\"failed to marshal outbound monitoring history: \", err)\n\t\treturn err\n\t}\n\tm.cache.SaveBinary(\"outbound_monitoring_history\", &adapter.SavedBinary{\n\t\tLastUpdated: time.Now(),\n\t\tContent:     content,\n\t})\n\treturn nil\n}",
            "func (m *OutboundMonitoring) saveHistory() error {\n\tif m.cache == nil {\n\t\treturn nil\n\t}\n\tm.saveAccess.Lock()\n\tdefer m.saveAccess.Unlock()\n\tfor {\n\t\tgen := m.resetGen.Load()\n\t\tm.cacheDirty.Store(false)\n\t\tm.resetAccess.RLock()\n\t\thistory := &History{\n\t\t\tOutboundData: make(map[string]*adapter.URLTestHistory),\n\t\t}\n\t\tfor tag, state := range m.reg().outbounds {\n\t\t\tif !canURLTest(state.outbound) {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tstate.mu.Lock()\n\t\t\th := state.history\n\t\t\tstate.mu.Unlock()\n\t\t\thistory.OutboundData[tag] = &h\n\t\t}\n\t\tm.resetAccess.RUnlock()\n\t\tcontent, err := json.Marshal(history)\n\t\tif err != nil {\n\t\t\tm.logger.Error(\"failed to marshal outbound monitoring history: \", err)\n\t\t\treturn err\n\t\t}\n\t\tm.cache.SaveBinary(\"outbound_monitoring_history\", &adapter.SavedBinary{\n\t\t\tLastUpdated: time.Now(),\n\t\t\tContent:     content,\n\t\t})\n\t\tif m.resetGen.Load() == gen {\n\t\t\treturn nil\n\t\t}\n\t}\n}",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tdefer func() {\n\t\tif m.cacheDirty.Swap(false) {\n\t\t\tm.saveHistory()\n\t\t}\n\t}()\n",
            "\tdefer func() {\n\t\tif m.cacheDirty.Load() {\n\t\t\tm.saveHistory()\n\t\t}\n\t}()\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\tfor tag, his := range history.OutboundData {\n\t\tif state, ok := m.reg().outbounds[tag]; ok && his != nil {\n",
            "\tfor tag, his := range history.OutboundData {\n\t\tif state, ok := m.reg().outbounds[tag]; ok && his != nil && canURLTest(state.outbound) {\n",
            outbound_monitoring_go,
        )
        if monitoring_failure_proof_go.is_file():
            monitoring_text = replace_once(
                monitoring_text,
                "\t\tif err == nil && len(sites) > 0 { //H\n\t\t\tdelay, err = m.carriesSites(state, delay, sites, needProof) //H\n\t\t} //H\n",
                "\t\tif err == nil && len(sites) > 0 { //H\n\t\t\tdelay, err = m.carriesSitesAt(task, state, task.resetSeq, delay, sites, needProof) //H\n\t\t} //H\n",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                "\tstate.enqueuedCycle = 0\n\tstate.invalid = outcome.err != nil\n",
                "\tstate.enqueuedCycle = 0\n\tstate.invalid = outcome.err != nil\n\tif outcome.err != nil {\n\t\tstate.answeredConn.Store(false)\n\t}\n",
                outbound_monitoring_go,
            )
        v6_ipinfo_call = "m.learnIpInfo(tag, out, known.IpInfo == nil || known.IpInfoFromCache, release) //H"
        v5_race_anchor = "\tif m.verifyIPv6 && (out.history.IPv6 == nil || out.history.IPv6FromCache) { //H: once per run, like the IP lookup\n\t\this.IPv6 = m.verifyIPv6Of(parent, out, m.urls[idx]) //H\n\t} //H\n\tif out.history.IpInfo == nil || out.history.IpInfoFromCache { //H: until looked up in this run\n\n\t\tctx, cancel2 := context.WithTimeout(parent, factor*m.urlTestTimeout) //H\n\t\tdefer cancel2()\n\n\t\tnewip, t, err := ipinfo.GetIpInfo(m.logger, ctx, out.outbound, m.ipInfoURL)\n\t\tif err == nil {\n\t\t\this.IpInfo = mergeIpInfo(out.history.IpInfo, newip)\n"
        if v6_ipinfo_call in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                "\tout.mu.Lock() //H: results of other tests of this outbound are stored meanwhile\n\tknown := out.history\n\tout.mu.Unlock()\n",
                "\tcurrent := m.getState(tag)\n\tif current == nil || current.outbound != out.outbound || !canURLTest(current.outbound) {\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tcurrent.mu.Lock()\n\tif current.resetSeq != seq {\n\t\tcurrent.mu.Unlock()\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tknown := current.history\n\tcurrent.mu.Unlock()\n",
                outbound_monitoring_go,
            )
            monitoring_text = replace_once(
                monitoring_text,
                v6_ipinfo_call,
                "m.learnIpInfoAt(tag, out, seq, known.IpInfo == nil || known.IpInfoFromCache, release) //H",
                outbound_monitoring_go,
            )
        elif v5_race_anchor in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                v5_race_anchor,
                "\tcurrent := m.getState(tag)\n\tif current == nil || current.outbound != out.outbound || !canURLTest(current.outbound) {\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tcurrent.mu.Lock()\n\tif current.resetSeq != seq {\n\t\tcurrent.mu.Unlock()\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tknown := current.history\n\tcurrent.mu.Unlock()\n\tif m.verifyIPv6 && (known.IPv6 == nil || known.IPv6FromCache) { //H: once per run, like the IP lookup\n\t\this.IPv6 = m.verifyIPv6Of(parent, out, m.urls[idx]) //H\n\t} //H\n\tif known.IpInfo == nil || known.IpInfoFromCache { //H: until looked up in this run\n\n\t\tctx, cancel2 := context.WithTimeout(parent, factor*m.urlTestTimeout) //H\n\t\tdefer cancel2()\n\n\t\tnewip, t, err := ipinfo.GetIpInfo(m.logger, ctx, out.outbound, m.ipInfoURL)\n\t\tif err == nil {\n\t\t\this.IpInfo = mergeIpInfo(known.IpInfo, newip)\n",
                outbound_monitoring_go,
            )
        old_collect_anchor = "\tfor tag, state := range m.reg().outbounds {\n\t\tif _, ok := m.reg().groups[tag]; ok {\n\t\t\tcontinue\n\t\t}\n"
        new_collect_anchor = "\t\tif _, ok := registry.groups[tag]; ok { //H\n\t\t\tcontinue\n\t\t}\n"
        if old_collect_anchor in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                old_collect_anchor,
                old_collect_anchor + "\t\tif !canURLTest(state.outbound) {\n\t\t\tcontinue\n\t\t}\n",
                outbound_monitoring_go,
            )
        elif new_collect_anchor in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                new_collect_anchor,
                new_collect_anchor + "\t\tif !canURLTest(state.outbound) {\n\t\t\tcontinue\n\t\t}\n",
                outbound_monitoring_go,
            )
        else:
            raise RuntimeError(f"Unexpected collectCycleTargets layout in {outbound_monitoring_go}")
        v5_apply_store = "\tm.history.StoreURLTestHistory(outcome.outboundTag, &state.history)\n"
        if v5_apply_store in monitoring_text:
            monitoring_text = replace_once(
                monitoring_text,
                v5_apply_store,
                "\tm.storeHistory(outcome.outboundTag, state.history)\n",
                outbound_monitoring_go,
            )
        reset_failure_fields = ""
        reset_dial_failures = ""
        reset_ip_lookup = ""
        clear_removed_failures = ""
        store_history_fn = ""
        if monitoring_exit_ip_go.is_file():
            reset_ip_lookup = "\tm.ipLookingUp.Delete(state.outbound)\n"
        if monitoring_failure_proof_go.is_file():
            reset_failure_fields = (
                "\tstate.failureChecked = time.Time{}\n"
                "\tstate.answeredConn.Store(false)\n"
                "\tstate.failedSites.Store(nil)\n"
            )
            reset_dial_failures = "\tm.dialFailures.Delete(outboundTag)\n"
            clear_removed_failures = "\t\tm.dialFailures.Delete(tag)\n"
        elif Path("common/monitoring/h_failure_check.go").is_file():
            reset_dial_failures = "\tm.dialFailures.Delete(outboundTag)\n"
            clear_removed_failures = "\t\tm.dialFailures.Delete(tag)\n"
        if not Path("common/monitoring/h_store_history.go").is_file():
            store_history_fn = (
                "\nfunc (m *OutboundMonitoring) storeHistory(tag string, history adapter.URLTestHistory) {\n"
                "\tif replacer, ok := m.history.(interface {\n"
                "\t\tReplaceURLTestHistory(tag string, history adapter.URLTestHistory)\n"
                "\t}); ok {\n"
                "\t\treplacer.ReplaceURLTestHistory(tag, history)\n"
                "\t\treturn\n"
                "\t}\n"
                "\tm.history.StoreURLTestHistory(tag, &history)\n"
                "}\n"
            )
        monitoring_text += (
            "\nfunc (state *outboundState) takeRunningTestLocked(old *outboundState) {\n"
            "\tif old.testing {\n"
            "\t\tstate.prevState = old\n"
            "\t} else if prev := old.prevState; prev != nil {\n"
            "\t\tprev.mu.Lock()\n"
            "\t\tif prev.testing {\n"
            "\t\t\tstate.prevState = prev\n"
            "\t\t}\n"
            "\t\tprev.mu.Unlock()\n"
            "\t}\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) syncHistoryOwners(registry *monitoringRegistry) {\n"
            "\tsyncer, ok := m.history.(interface {\n"
            "\t\tSyncURLTestOwners(map[string]adapter.Outbound)\n"
            "\t})\n"
            "\tif !ok {\n"
            "\t\treturn\n"
            "\t}\n"
            "\towners := make(map[string]adapter.Outbound, len(registry.outbounds))\n"
            "\tfor tag, state := range registry.outbounds {\n"
            "\t\towners[tag] = state.outbound\n"
            "\t}\n"
            "\tsyncer.SyncURLTestOwners(owners)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) clearStateLocked(outboundTag string, state *outboundState) bool {\n"
            "\tm.resetGen.Add(1)\n"
            "\tstate.mu.Lock()\n"
            "\tstate.resetSeq++\n"
            "\tstate.invalid = true\n"
            "\tstate.queued = false\n"
            "\tstate.priorityQueued = false\n"
            "\tstate.enqueuedCycle = 0\n"
            "\tstate.tentative = false\n"
            "\tstate.confirmed = adapter.URLTestHistory{}\n"
            "\tstate.history = adapter.URLTestHistory{}\n"
            "\tstate.from_cache = false\n"
            + reset_failure_fields
            + "\tstate.mu.Unlock()\n"
            + reset_ip_lookup
            + reset_dial_failures
            + "\tm.ipv6Access.Lock()\n"
            "\tdelete(m.ipv6, outboundTag)\n"
            "\tm.ipv6Access.Unlock()\n"
            "\tnotifyHistory := false\n"
            "\tif clearer, ok := m.history.(interface{ ClearURLTestHistoryQuiet(string) }); ok {\n"
            "\t\tclearer.ClearURLTestHistoryQuiet(outboundTag)\n"
            "\t\tnotifyHistory = true\n"
            "\t} else if clearer, ok := m.history.(interface{ ClearURLTestHistory(string) }); ok {\n"
            "\t\tclearer.ClearURLTestHistory(outboundTag)\n"
            "\t}\n"
            "\tm.cacheDirty.Store(true)\n"
            "\treturn notifyHistory\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) purgeDisabledLocked(previous, registry *monitoringRegistry) bool {\n"
            "\tm.syncHistoryOwners(registry)\n"
            "\tif previous != nil {\n"
            "\t\tfor tag, old := range previous.outbounds {\n"
            "\t\t\tcur, kept := registry.outbounds[tag]\n"
            "\t\t\tif !kept || cur.outbound != old.outbound {\n"
            + clear_removed_failures
            + "\t\t\t\tm.ipv6Access.Lock()\n"
            "\t\t\t\tdelete(m.ipv6, tag)\n"
            "\t\t\t\tm.ipv6Access.Unlock()\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            "\tnotifyHistory := false\n"
            "\tfor tag, state := range registry.outbounds {\n"
            "\t\tif canURLTest(state.outbound) {\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tstate.mu.Lock()\n"
            "\t\thasState := state.history.Delay != 0 || !state.history.Time.IsZero() || state.history.Error != \"\" || state.history.IpInfo != nil || state.history.IPv6 != nil || state.history.LastGood != 0 || state.confirmed.Delay != 0 || state.from_cache || state.tentative || state.queued || state.priorityQueued\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\tm.ipv6Access.Lock()\n"
            "\t\t_, hasIPv6 := m.ipv6[tag]\n"
            "\t\tm.ipv6Access.Unlock()\n"
            "\t\thasHistory := m.history != nil && m.history.LoadURLTestHistory(tag) != nil\n"
            "\t\tif hasState || hasIPv6 || hasHistory {\n"
            "\t\t\tif m.clearStateLocked(tag, state) {\n"
            "\t\t\t\tnotifyHistory = true\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            "\treturn notifyHistory\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) ResetURLTest(outboundTag string) {\n"
            "\tm.resetURLTest(outboundTag, nil)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) ResetURLTestFor(outbound adapter.Outbound) {\n"
            "\tif outbound == nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tm.resetURLTest(outbound.Tag(), outbound)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) resetURLTest(outboundTag string, expected adapter.Outbound) {\n"
            "\tm.reloadAccess.Lock()\n"
            "\tm.resetAccess.Lock()\n"
            "\tstate := m.getState(outboundTag)\n"
            "\tif state == nil || (expected != nil && state.outbound != expected) {\n"
            "\t\tm.resetAccess.Unlock()\n"
            "\t\tm.reloadAccess.Unlock()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tcanTest := canURLTest(state.outbound)\n"
            "\tnotifyHistory := m.clearStateLocked(outboundTag, state)\n"
            "\tm.resetAccess.Unlock()\n"
            "\tm.reloadAccess.Unlock()\n"
            "\tif notifyHistory {\n"
            "\t\tif notifier, ok := m.history.(interface{ NotifyUpdated() }); ok {\n"
            "\t\t\tnotifier.NotifyUpdated()\n"
            "\t\t}\n"
            "\t}\n"
            "\tif m.cache != nil && m.cacheDirty.Load() {\n"
            "\t\t_ = m.saveHistory()\n"
            "\t}\n"
            "\tif canTest {\n"
            "\t\t_ = m.TestNow(outboundTag)\n"
            "\t} else {\n"
            "\t\tm.emitAllGroupEvents(m.reg())\n"
            "\t}\n"
            "}\n"
            "\nfunc canURLTest(outbound adapter.Outbound) bool {\n"
            "\tif checker, ok := outbound.(interface{ CanURLTest() bool }); ok {\n"
            "\t\treturn checker.CanURLTest()\n"
            "\t}\n"
            "\treturn true\n"
            "}\n"
            + store_history_fn
        )
        outbound_monitoring_go.write_text(monitoring_text)

# Support platform power event listeners (including SING_BOX_POWER_SOCK on Linux and Android)
assets_dir = Path(__file__).resolve().parent
route_dir = Path("route")
if not route_dir.is_dir():
    raise RuntimeError(f"Expected directory not found: {route_dir}")
for power_file in ("power_darwin.go", "power_linux.go", "power_other.go"):
    (route_dir / power_file).write_bytes((assets_dir / power_file).read_bytes())

route_network_go = route_dir / "network.go"
if not route_network_go.is_file():
    raise RuntimeError(f"Expected file not found: {route_network_go}")
network_text = route_network_go.read_text()
if "newPlatformPowerListener(" not in network_text:
    network_text = replace_once(
        network_text,
        'if runtime.GOOS == "windows" {',
        'if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "android" {',
        route_network_go,
    )
    network_text = replace_once(
        network_text,
        "winpowrprof.NewEventListener(r.notifyWindowsPowerEvent)",
        "newPlatformPowerListener(r.notifyWindowsPowerEvent)",
        route_network_go,
    )
    route_network_go.write_text(network_text)

# Emit ICMP/ICMPv6 Port Unreachable for TPROXY UDP rejections carrying R.ErrReset and unwrap v4-mapped destinations
redirect_dir = Path("protocol/redirect")
if redirect_dir.is_dir():
    for icmp_file in ("tproxy_icmp_linux.go", "tproxy_icmp_other.go", "tproxy_icmp_linux_test.go"):
        (redirect_dir / icmp_file).write_bytes((assets_dir / icmp_file).read_bytes())

    tproxy_go = redirect_dir / "tproxy.go"
    if tproxy_go.is_file():
        tproxy_text = tproxy_go.read_text()
        tproxy_changed = False
        if "M.SocksaddrFromNetIP(destination).Unwrap()" not in tproxy_text:
            tproxy_text = replace_once(
                tproxy_text,
                "M.SocksaddrFromNetIP(destination)",
                "M.SocksaddrFromNetIP(destination).Unwrap()",
                tproxy_go,
            )
            tproxy_changed = True
        if "icmpSender" not in tproxy_text:
            tproxy_text = replace_once(
                tproxy_text,
                "\tudpNat   *tun.UDPNat\n",
                "\tudpNat     *tun.UDPNat\n\ticmpSender *tproxyICMPSender\n",
                tproxy_go,
            )
            tproxy_text = replace_once(
                tproxy_text,
                "\t\tlogger:  logger,\n\t}\n",
                "\t\tlogger:     logger,\n\t\ticmpSender: newTProxyICMPSender(ctx, options.ListenOptions),\n\t}\n",
                tproxy_go,
            )
            tproxy_text = replace_once(
                tproxy_text,
                "\tscope.Add(t.listener.Close)\n",
                "\tscope.Add(t.listener.Close)\n\tscope.Add(t.icmpSender.close)\n",
                tproxy_go,
            )
            tproxy_text = replace_once(
                tproxy_text,
                "\treturn true, ctx, writer, func(it error) {\n",
                "\treturn true, ctx, writer, func(it error) {\n\t\tt.icmpSender.send(writer.source, writer.destination.AddrPort(), it)\n",
                tproxy_go,
            )
            tproxy_changed = True
        if tproxy_changed:
            tproxy_go.write_text(tproxy_text)

# Prefer Mark==0 0xFFFF rules and live unicast default routes when detecting Android's default interface without PlatformInterface
monitor_android_go = Path("replace/sing-tun/monitor_android.go")
if monitor_android_go.is_file():
    monitor_text = monitor_android_go.read_text()
    if "fallbackTableIndex" not in monitor_text:
        if '"golang.org/x/sys/unix"' not in monitor_text:
            monitor_text = replace_once(
                monitor_text,
                '\tE "github.com/sagernet/sing/common/exceptions"\n)',
                '\tE "github.com/sagernet/sing/common/exceptions"\n\n\t"golang.org/x/sys/unix"\n)',
                monitor_android_go,
            )
        monitor_text = replace_once(
            monitor_text,
            "\tvar defaultTableIndex int\n\tvar vpnEnabled bool\n",
            "\tvar defaultTableIndex int\n\tvar fallbackTableIndex int\n\tvar vpnEnabled bool\n",
            monitor_android_go,
        )
        monitor_text = replace_once(
            monitor_text,
            "\t\tif rule.Mask == 0xFFFF {\n\t\t\tdefaultTableIndex = rule.Table\n\t\t\tbreak\n\t\t}\n\t}\n",
            "\t\tif rule.UIDRange != nil || rule.Table == 0 {\n\t\t\tcontinue\n\t\t}\n\t\tif rule.Mask == 0xFFFF {\n\t\t\tif rule.Mark == 0 {\n\t\t\t\tdefaultTableIndex = rule.Table\n\t\t\t\tbreak\n\t\t\t}\n\t\t\tif fallbackTableIndex == 0 {\n\t\t\t\tfallbackTableIndex = rule.Table\n\t\t\t}\n\t\t}\n\t}\n\tif defaultTableIndex == 0 {\n\t\tdefaultTableIndex = fallbackTableIndex\n\t}\n",
            monitor_android_go,
        )
        monitor_text = replace_once(
            monitor_text,
            "\tvar link netlink.Link\n\tlink, err = netlink.LinkByIndex(routes[0].LinkIndex)\n",
            '\tlinkIndex := selectDefaultRouteLinkIndex(routes)\n\tif linkIndex == 0 {\n\t\treturn E.Extend(ErrNoRoute, "no usable route in default table ", defaultTableIndex)\n\t}\n\n\tvar link netlink.Link\n\tlink, err = netlink.LinkByIndex(linkIndex)\n',
            monitor_android_go,
        )
        monitor_text += (
            "\nfunc selectDefaultRouteLinkIndex(routes []netlink.Route) int {\n"
            "\tfor _, route := range routes {\n"
            "\t\tif route.Type != unix.RTN_UNICAST || route.Flags&unix.RTNH_F_DEAD != 0 {\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tlinkIndex := route.LinkIndex\n"
            "\t\tif linkIndex == 0 {\n"
            "\t\t\tfor _, nexthop := range route.MultiPath {\n"
            "\t\t\t\tif nexthop.Flags&unix.RTNH_F_DEAD == 0 && nexthop.LinkIndex > 0 {\n"
            "\t\t\t\t\tlinkIndex = nexthop.LinkIndex\n"
            "\t\t\t\t\tbreak\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t\tif linkIndex <= 0 {\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tif route.Dst == nil {\n"
            "\t\t\treturn linkIndex\n"
            "\t\t}\n"
            "\t\tif ones, _ := route.Dst.Mask.Size(); ones == 0 {\n"
            "\t\t\treturn linkIndex\n"
            "\t\t}\n"
            "\t}\n"
            "\treturn 0\n"
            "}\n"
        )
        monitor_android_go.write_text(monitor_text)

hiddify_tags = [
    "with_gvisor",
    "with_grpc",
    "with_awg",
    "with_masque",
    "with_kcp",
    "with_sudoku",
    "with_shadowquic",
    "with_bond",
    "with_call",
    "with_xdrive",
]

build_libbox = Path("cmd/internal/build_libbox/main.go")
if build_libbox.is_file():
    text = build_libbox.read_text()
    marker = 'notMemcTags = append(notMemcTags, "with_low_memory")'
    if marker not in text:
        raise RuntimeError(f"Expected marker not found in {build_libbox}")
    tag_args = ", ".join(f'"{t}"' for t in hiddify_tags)
    addition = f'\n\tsharedTags = append(sharedTags, {tag_args})'
    build_libbox.write_text(text.replace(marker, marker + addition, 1))

# Compare -hiddify-<semver> suffixes so SFW update checks distinguish fork releases sharing a base version
badversion_go = Path("common/badversion/version.go")
if badversion_go.is_file():
    badversion_text = badversion_go.read_text()
    if "forkVersion" not in badversion_text:
        badversion_text = replace_once(
            badversion_text,
            "\tPreReleaseVersion    int\n}\n",
            "\tPreReleaseVersion    int\n\t// Value type keeps Version comparable with ==\n\tfork                 forkVersion\n}\n\ntype forkVersion struct {\n\thas                  bool\n\tmajor                int\n\tminor                int\n\tpatch                int\n\tcommit               string\n\tpreReleaseIdentifier string\n\tpreReleaseVersion    int\n}\n",
            badversion_go,
        )
        badversion_text = replace_once(
            badversion_text,
            "\t\tif preReleaseIdentifier < anotherPreReleaseIdentifier {\n\t\t\treturn true\n\t\t} else if preReleaseIdentifier > anotherPreReleaseIdentifier {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn false\n}\n",
            "\t\tif preReleaseIdentifier < anotherPreReleaseIdentifier {\n\t\t\treturn true\n\t\t} else if preReleaseIdentifier > anotherPreReleaseIdentifier {\n\t\t\treturn false\n\t\t}\n\t}\n\tif v.PreReleaseIdentifier == anotherVersion.PreReleaseIdentifier {\n\t\treturn compareForkVersion(v.fork, anotherVersion.fork)\n\t}\n\treturn false\n}\n\nfunc compareForkVersion(left forkVersion, right forkVersion) bool {\n\tif left.has != right.has {\n\t\treturn left.has\n\t}\n\tif !left.has {\n\t\treturn false\n\t}\n\tif left.major > right.major {\n\t\treturn true\n\t} else if left.major < right.major {\n\t\treturn false\n\t}\n\tif left.minor > right.minor {\n\t\treturn true\n\t} else if left.minor < right.minor {\n\t\treturn false\n\t}\n\tif left.patch > right.patch {\n\t\treturn true\n\t} else if left.patch < right.patch {\n\t\treturn false\n\t}\n\tif left.preReleaseIdentifier == \"\" && right.preReleaseIdentifier != \"\" {\n\t\treturn true\n\t} else if left.preReleaseIdentifier != \"\" && right.preReleaseIdentifier == \"\" {\n\t\treturn false\n\t}\n\tif left.preReleaseIdentifier != \"\" && right.preReleaseIdentifier != \"\" {\n\t\tif left.preReleaseIdentifier == right.preReleaseIdentifier {\n\t\t\tif left.preReleaseVersion > right.preReleaseVersion {\n\t\t\t\treturn true\n\t\t\t} else if left.preReleaseVersion < right.preReleaseVersion {\n\t\t\t\treturn false\n\t\t\t}\n\t\t}\n\t\tleftRank := parsePreReleaseIdentifier(left.preReleaseIdentifier)\n\t\trightRank := parsePreReleaseIdentifier(right.preReleaseIdentifier)\n\t\tif leftRank < rightRank {\n\t\t\treturn true\n\t\t} else if leftRank > rightRank {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn false\n}\n",
            badversion_go,
        )
        badversion_text = replace_once(
            badversion_text,
            '\t} else if strings.HasPrefix(identifier, "alpha") {\n\t\treturn 3\n\t}\n\treturn 0\n',
            '\t} else if strings.HasPrefix(identifier, "alpha") {\n\t\treturn 3\n\t} else if strings.HasPrefix(identifier, "dev") {\n\t\treturn 4\n\t}\n\treturn 0\n',
            badversion_go,
        )
        old_parse = (
            "func Parse(versionName string) (version Version) {\n"
            '\tversionName = strings.TrimPrefix(versionName, "v")\n'
            '\tif strings.Contains(versionName, "-") {\n'
            '\t\tparts := strings.Split(versionName, "-")\n'
            "\t\tversionName = parts[0]\n"
            "\t\tidentifier := parts[1]\n"
            '\t\tif strings.Contains(identifier, ".") {\n'
            '\t\t\tidentifierParts := strings.Split(identifier, ".")\n'
            "\t\t\tversion.PreReleaseIdentifier = identifierParts[0]\n"
            "\t\t\tif len(identifierParts) >= 2 {\n"
            "\t\t\t\tversion.PreReleaseVersion, _ = strconv.Atoi(identifierParts[1])\n"
            "\t\t\t}\n"
            "\t\t} else {\n"
            '\t\t\tif strings.HasPrefix(identifier, "alpha") {\n'
            '\t\t\t\tversion.PreReleaseIdentifier = "alpha"\n'
            "\t\t\t\tversion.PreReleaseVersion, _ = strconv.Atoi(identifier[5:])\n"
            '\t\t\t} else if strings.HasPrefix(identifier, "beta") {\n'
            '\t\t\t\tversion.PreReleaseIdentifier = "beta"\n'
            "\t\t\t\tversion.PreReleaseVersion, _ = strconv.Atoi(identifier[4:])\n"
            "\t\t\t} else {\n"
            "\t\t\t\tversion.Commit = identifier\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            '\tversionElements := strings.Split(versionName, ".")\n'
            "\tversionLen := len(versionElements)\n"
            "\tif versionLen >= 1 {\n"
            "\t\tversion.Major, _ = strconv.Atoi(versionElements[0])\n"
            "\t}\n"
            "\tif versionLen >= 2 {\n"
            "\t\tversion.Minor, _ = strconv.Atoi(versionElements[1])\n"
            "\t}\n"
            "\tif versionLen >= 3 {\n"
            "\t\tversion.Patch, _ = strconv.Atoi(versionElements[2])\n"
            "\t}\n"
            "\treturn\n"
            "}\n"
        )
        new_parse = (
            "func Parse(versionName string) (version Version) {\n"
            '\tversionName = strings.TrimPrefix(versionName, "v")\n'
            '\tbasePart, forkPart, hasFork := strings.Cut(versionName, "-hiddify-")\n'
            "\tbase := parseSingleVersion(basePart)\n"
            "\tversion = Version{\n"
            "\t\tMajor:                base.major,\n"
            "\t\tMinor:                base.minor,\n"
            "\t\tPatch:                base.patch,\n"
            "\t\tCommit:               base.commit,\n"
            "\t\tPreReleaseIdentifier: base.preReleaseIdentifier,\n"
            "\t\tPreReleaseVersion:    base.preReleaseVersion,\n"
            "\t}\n"
            '\tif hasFork && forkPart != "" {\n'
            "\t\tfork := parseSingleVersion(forkPart)\n"
            "\t\tfork.has = true\n"
            "\t\tversion.fork = fork\n"
            "\t}\n"
            "\treturn\n"
            "}\n\n"
            "func parseSingleVersion(versionName string) (version forkVersion) {\n"
            '\tif strings.Contains(versionName, "-") {\n'
            '\t\tparts := strings.Split(versionName, "-")\n'
            "\t\tversionName = parts[0]\n"
            "\t\tidentifier := parts[1]\n"
            '\t\tif strings.Contains(identifier, ".") {\n'
            '\t\t\tidentifierParts := strings.Split(identifier, ".")\n'
            "\t\t\tversion.preReleaseIdentifier = identifierParts[0]\n"
            "\t\t\tif len(identifierParts) >= 2 {\n"
            "\t\t\t\tversion.preReleaseVersion, _ = strconv.Atoi(identifierParts[1])\n"
            "\t\t\t}\n"
            "\t\t} else {\n"
            '\t\t\tif strings.HasPrefix(identifier, "alpha") {\n'
            '\t\t\t\tversion.preReleaseIdentifier = "alpha"\n'
            "\t\t\t\tversion.preReleaseVersion, _ = strconv.Atoi(identifier[5:])\n"
            '\t\t\t} else if strings.HasPrefix(identifier, "beta") {\n'
            '\t\t\t\tversion.preReleaseIdentifier = "beta"\n'
            "\t\t\t\tversion.preReleaseVersion, _ = strconv.Atoi(identifier[4:])\n"
            "\t\t\t} else {\n"
            "\t\t\t\tversion.commit = identifier\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            '\tversionElements := strings.Split(versionName, ".")\n'
            "\tversionLen := len(versionElements)\n"
            "\tif versionLen >= 1 {\n"
            "\t\tversion.major, _ = strconv.Atoi(versionElements[0])\n"
            "\t}\n"
            "\tif versionLen >= 2 {\n"
            "\t\tversion.minor, _ = strconv.Atoi(versionElements[1])\n"
            "\t}\n"
            "\tif versionLen >= 3 {\n"
            "\t\tversion.patch, _ = strconv.Atoi(versionElements[2])\n"
            "\t}\n"
            "\treturn\n"
            "}\n"
        )
        badversion_text = replace_once(badversion_text, old_parse, new_parse, badversion_go)
        badversion_go.write_text(badversion_text)

ffi_json = Path("experimental/libbox/ffi.json")
if ffi_json.is_file():
    data = json.loads(ffi_json.read_text())
    tags = data.setdefault("build", {}).setdefault("tags", [])
    for tag in hiddify_tags:
        if tag not in tags:
            tags.append(tag)
    # Hiddify exports Go-only helpers that sing-ffi cannot bind
    excludes = data.setdefault("exclude", [])
    hiddify_exports = [
        "BaseContext",
        "CheckConfigOptions",
        "FromContext",
        "OOMKillerOptions",
        "OOMRecorderOptionsFor",
        "SetMemoryLimit",
        "WrapPlatformInterface",
    ]
    libbox_dir = ffi_json.parent
    for go_file in [libbox_dir / "export.go", *sorted(libbox_dir.glob("h_*.go"))]:
        if go_file.is_file() and not go_file.name.endswith("_test.go"):
            hiddify_exports.extend(re.findall(r"^func\s+([A-Z][A-Za-z0-9_]*)\s*\(", go_file.read_text(), re.M))
    for symbol in hiddify_exports:
        if symbol not in excludes:
            excludes.append(symbol)
    if args.platform == "android":
        # Skip android-legacy; this workflow only builds minSdk 24 otherRelease
        data["platforms"] = [p for p in data.get("platforms", []) if p.get("id") != "android-legacy"]
    elif args.platform == "windows":
        # Limit C# packaging to win-x64 so sing-ffi builds natively with MinGW without Zig
        for platform in data.get("platforms", []):
            if platform.get("id") == "windows" or platform.get("type") == "csharp":
                platform["targets"] = ["windows/amd64"]
    ffi_json.write_text(json.dumps(data, indent=2) + "\n")
