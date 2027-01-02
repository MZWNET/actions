#!/usr/bin/env python3
import argparse
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser(description="Patch hiddify-sing-box for SFA or SFW builds")
parser.add_argument("--platform", choices=("android", "windows"), default="android")
args = parser.parse_args()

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

def replace_once(text: str, old: str, new: str, path: Path) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence of anchor in {path}, found {count}: {old!r}")
    return text.replace(old, new, 1)

# Upgrade sing-netbird past the low-order X25519 init panic triggered by x/crypto v0.62.0
go_mod = Path("go.mod")
go_sum = Path("go.sum")
old_netbird = "github.com/sagernet/sing-netbird v0.0.0-20261228130444-6569766d03f4"
new_netbird = "github.com/sagernet/sing-netbird v0.0.0-20261229025045-42d272757dbb"
if go_mod.is_file():
    go_mod_text = go_mod.read_text()
    if old_netbird in go_mod_text:
        if not go_sum.is_file():
            raise RuntimeError(f"Expected file not found: {go_sum}")
        go_mod_text = replace_once(
            go_mod_text,
            f"\t{old_netbird}\n",
            f"\t{new_netbird}\n",
            go_mod,
        )
        go_sum_text = replace_once(
            go_sum.read_text(),
            f"{old_netbird} h1:xGj6+kIJNQ119XjdDNWzdSLNMJxc+TAgaIml2MOjSPE=\n"
            f"{old_netbird}/go.mod h1:hEhPO1bsMCCpP4KwDUJZSPXTDb42nVgvCze/eVGaVmc=\n",
            f"{new_netbird} h1:YiGvsq7DX5IDej3CGi8vj7crjp2LLNdBjGoHp1VlSFg=\n"
            f"{new_netbird}/go.mod h1:hEhPO1bsMCCpP4KwDUJZSPXTDb42nVgvCze/eVGaVmc=\n",
            go_sum,
        )
        go_mod.write_text(go_mod_text)
        go_sum.write_text(go_sum_text)

# Gate /derp behind verify_client_endpoint readiness and disable the unauthenticated /bootstrap-dns proxy route
derp_service_go = Path("service/derp/service.go")
if derp_service_go.is_file():
    derp_text = derp_service_go.read_text()
    if "d.verifyReady." not in derp_text:
        if '"sync/atomic"' not in derp_text:
            derp_text = replace_once(
                derp_text,
                '\t"slices"\n',
                '\t"slices"\n\t"sync/atomic"\n',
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
            "\t\tdnsRouter := service.FromContext[adapter.DNSRouter](d.ctx)\n",
            "",
            derp_service_go,
        )
        derp_text = replace_once(
            derp_text,
            "\t\t\tLookup: func(ctx context.Context, domain string) ([]netip.Addr, error) {\n"
            "\t\t\t\treturn dnsRouter.Lookup(ctx, domain, adapter.DNSQueryOptions{})\n"
            "\t\t\t},\n",
            "",
            derp_service_go,
        )
        derp_text = replace_once(
            derp_text,
            "\t\thttpServer := &http.Server{Handler: server.Handler()}\n",
            "\t\td.verifyReady.Store(len(d.verifyClientEndpoint) == 0)\n"
            "\t\tderpHandler := server.Handler()\n"
            "\t\tderpMux := http.NewServeMux()\n"
            '\t\tderpMux.Handle("/", derpHandler)\n'
            '\t\tderpMux.Handle("/bootstrap-dns", http.NotFoundHandler())\n'
            '\t\tderpMux.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n'
            "\t\t\tif !d.verifyReady.Load() {\n"
            '\t\t\t\thttp.Error(w, "DERP client verifier not ready", http.StatusServiceUnavailable)\n'
            "\t\t\t\treturn\n"
            "\t\t\t}\n"
            "\t\t\tderpHandler.ServeHTTP(w, r)\n"
            "\t\t}))\n"
            "\t\thttpServer := &http.Server{Handler: derpMux}\n",
            derp_service_go,
        )
        if "adapter.EndpointManager" in derp_text:
            lookup_block = (
                "\t\t\tendpointManager := service.FromContext[adapter.EndpointManager](d.ctx)\n"
                "\t\t\tfor _, endpointTag := range d.verifyClientEndpoint {\n"
                "\t\t\t\tendpoint, loaded := endpointManager.Get(endpointTag)\n"
            )
        else:
            lookup_block = (
                "\t\t\toutboundManager := service.FromContext[adapter.OutboundManager](d.ctx)\n"
                "\t\t\tfor _, endpointTag := range d.verifyClientEndpoint {\n"
                "\t\t\t\tendpoint, loaded := outboundManager.Outbound(endpointTag)\n"
            )
        derp_text = replace_once(
            derp_text,
            "\tcase adapter.StartStatePostStart:\n"
            "\t\tfor _, options := range d.meshWith {\n",
            "\tcase adapter.StartStatePostStart:\n"
            "\t\tif len(d.verifyClientEndpoint) > 0 {\n"
            + lookup_block
            + "\t\t\t\tif !loaded {\n"
            '\t\t\t\t\treturn E.New("verify_client_endpoint: endpoint not found: ", endpointTag)\n'
            "\t\t\t\t}\n"
            "\t\t\t\tif err := adapter.StatusError(endpoint); err != nil {\n"
            '\t\t\t\t\treturn E.Cause(err, "verify_client_endpoint: endpoint/tailscale[", endpointTag, "] failed to start")\n'
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\td.verifyReady.Store(true)\n"
            "\t\t}\n"
            "\t\tfor _, options := range d.meshWith {\n",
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
        monitor_text, replaced = re.subn(
            r"^\tmyInterfaces[ \t]+\[\]string\n",
            "\tmyInterfacesAccess sync.Mutex\n\tmyInterfaces       []string\n",
            monitor_text,
            flags=re.M,
        )
        if replaced != 1:
            raise RuntimeError(f"Expected 1 occurrence of myInterfaces field in {libbox_monitor_go}, found {replaced}")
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

# Exclude sing-box's own TUN and bridge interfaces so Tailscale does not advertise 198.51.100.1 as a local endpoint
tailscale_env_go = Path("protocol/tailscale/environment.go")
if tailscale_env_go.is_file():
    env_text = tailscale_env_go.read_text()
    if "externalInterfaceFinder" not in env_text:
        net_import = "" if '\t"net"\n' in env_text else '\t"net"\n'
        env_text = replace_once(
            env_text,
            '\t"net/netip"\n',
            f'{net_import}\t"net/netip"\n\t"slices"\n\t"strconv"\n',
            tailscale_env_go,
        )
        env_text = replace_once(
            env_text,
            '\tE "github.com/sagernet/sing/common/exceptions"\n',
            '\t"github.com/sagernet/sing/common"\n\t"github.com/sagernet/sing/common/control"\n\tE "github.com/sagernet/sing/common/exceptions"\n',
            tailscale_env_go,
        )
        env_text = replace_once(
            env_text,
            '\t"github.com/sagernet/sing/common/ntp"\n',
            '\t"github.com/sagernet/sing/common/ntp"\n\t"github.com/sagernet/sing/common/x/list"\n',
            tailscale_env_go,
        )
        env_text = replace_once(
            env_text,
            "\t\tInterfaceFinder: networkManager.InterfaceFinder(),\n",
            "\t\tInterfaceFinder: &externalInterfaceFinder{InterfaceFinder: networkManager.InterfaceFinder(), networkManager: networkManager},\n",
            tailscale_env_go,
        )
        env_text += (
            "\ntype externalInterfaceFinder struct {\n"
            "\tcontrol.InterfaceFinder\n"
            "\tnetworkManager adapter.NetworkManager\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) excludedNames() []string {\n"
            "\tvar excluded []string\n"
            "\tif monitor := f.networkManager.InterfaceMonitor(); monitor != nil {\n"
            "\t\texcluded = monitor.MyInterfaces()\n"
            "\t}\n"
            "\tbridge := f.networkManager.BridgeInterfaces()\n"
            "\tif len(bridge) == 0 {\n"
            "\t\treturn excluded\n"
            "\t}\n"
            "\treturn append(slices.Clone(excluded), bridge...)\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) isExcluded(name string) bool {\n"
            "\treturn slices.Contains(f.excludedNames(), name)\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) filterInterfaces(interfaces []control.Interface) []control.Interface {\n"
            "\texcluded := f.excludedNames()\n"
            "\tif len(excluded) == 0 {\n"
            "\t\treturn interfaces\n"
            "\t}\n"
            "\treturn common.Filter(interfaces, func(it control.Interface) bool {\n"
            "\t\treturn !slices.Contains(excluded, it.Name)\n"
            "\t})\n"
            "}\n"
            "\nfunc missingInterfaceError(addr net.Addr) error {\n"
            '\treturn &net.OpError{Op: "route", Net: "ip+net", Addr: addr, Err: E.New("no such network interface")}\n'
            "}\n"
            "\nfunc (f *externalInterfaceFinder) Interfaces() []control.Interface {\n"
            "\treturn f.filterInterfaces(f.InterfaceFinder.Interfaces())\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) ByName(name string) (*control.Interface, error) {\n"
            "\tiif, err := f.InterfaceFinder.ByName(name)\n"
            "\tif err != nil {\n"
            "\t\treturn nil, err\n"
            "\t}\n"
            "\tif f.isExcluded(iif.Name) {\n"
            "\t\treturn nil, missingInterfaceError(&net.IPAddr{})\n"
            "\t}\n"
            "\treturn iif, nil\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) ByIndex(index int) (*control.Interface, error) {\n"
            "\tiif, err := f.InterfaceFinder.ByIndex(index)\n"
            "\tif err != nil {\n"
            "\t\treturn nil, err\n"
            "\t}\n"
            "\tif f.isExcluded(iif.Name) {\n"
            "\t\treturn nil, missingInterfaceError(&net.IPAddr{})\n"
            "\t}\n"
            "\treturn iif, nil\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) ByAddr(addr netip.Addr) (*control.Interface, error) {\n"
            '\tif addr.Zone() != "" {\n'
            "\t\tindex, err := strconv.Atoi(addr.Zone())\n"
            "\t\tif err == nil {\n"
            "\t\t\treturn f.ByIndex(index)\n"
            "\t\t}\n"
            "\t\treturn f.ByName(addr.Zone())\n"
            "\t}\n"
            "\tinterfaces := f.Interfaces()\n"
            "\tfor i := range interfaces {\n"
            "\t\tiif := &interfaces[i]\n"
            "\t\tif iif.Flags&net.FlagRunning == 0 {\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tfor _, prefix := range iif.Addresses {\n"
            "\t\t\tif prefix.Addr() == addr {\n"
            "\t\t\t\treturn iif, nil\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            "\tfor i := range interfaces {\n"
            "\t\tiif := &interfaces[i]\n"
            "\t\tif iif.Flags&net.FlagRunning == 0 {\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tfor _, prefix := range iif.Addresses {\n"
            "\t\t\tif prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {\n"
            "\t\t\t\tcontinue\n"
            "\t\t\t}\n"
            "\t\t\tif prefix.Contains(addr) {\n"
            "\t\t\t\treturn iif, nil\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            "\treturn nil, missingInterfaceError(&net.IPAddr{IP: addr.AsSlice()})\n"
            "}\n"
            "\nfunc (f *externalInterfaceFinder) RegisterInterfaceUpdateCallback(callback control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {\n"
            "\treturn f.InterfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {\n"
            "\t\tcallback(f.filterInterfaces(interfaces))\n"
            "\t})\n"
            "}\n"
        )
        tailscale_env_go.write_text(env_text)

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
            "func (s *HistoryStorage) ClearURLTestHistoryQuiet(tag string) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.access.Lock()\n\tif s.clearSeq == nil {\n\t\ts.clearSeq = make(map[string]uint64)\n\t}\n\ts.clearSeq[tag]++\n\tdelete(s.delayHistory, tag)\n\ts.access.Unlock()\n}\n\nfunc (s *HistoryStorage) ClearURLTestHistory(tag string) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.ClearURLTestHistoryQuiet(tag)\n\ts.notifyUpdated()\n}\n\nfunc (s *HistoryStorage) SyncURLTestOwners(owners map[string]adapter.Outbound) {\n\tif s == nil {\n\t\treturn\n\t}\n\ts.access.Lock()\n\tif s.clearSeq == nil {\n\t\ts.clearSeq = make(map[string]uint64)\n\t}\n\tfor tag, prev := range s.owners {\n\t\tif cur, ok := owners[tag]; !ok || cur != prev {\n\t\t\ts.clearSeq[tag]++\n\t\t}\n\t}\n\ts.owners = owners\n\ts.access.Unlock()\n}\n\nfunc (s *HistoryStorage) URLTestGeneration(tag string, detour adapter.Outbound) (clearSeq uint64, detourEpoch uint64) {\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\tif s == nil {\n\t\treturn 0, detourEpoch\n\t}\n\ts.access.RLock()\n\tclearSeq = s.clearSeq[tag]\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\ts.access.RUnlock()\n\treturn clearSeq, detourEpoch\n}\n\nfunc (s *HistoryStorage) clearIfDisabled(tag string, clearSeq uint64, detourEpoch uint64, detour adapter.Outbound) {\n\tif s == nil {\n\t\treturn\n\t}\n\tvar changed bool\n\ts.access.Lock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, ok := s.owners[tag]; !ok || owner != detour {\n\t\t\ts.access.Unlock()\n\t\t\treturn\n\t\t}\n\t}\n\tif _, existed := s.delayHistory[tag]; existed && s.clearSeq[tag] == clearSeq {\n\t\tdisabled := false\n\t\tif checker, ok := detour.(interface{ CanURLTest() bool }); ok && !checker.CanURLTest() {\n\t\t\tdisabled = true\n\t\t}\n\t\tsameEpoch := true\n\t\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok {\n\t\t\tsameEpoch = ep.URLTestEpoch() == detourEpoch\n\t\t}\n\t\tif disabled && sameEpoch {\n\t\t\tif s.clearSeq == nil {\n\t\t\t\ts.clearSeq = make(map[string]uint64)\n\t\t\t}\n\t\t\ts.clearSeq[tag]++\n\t\t\tdelete(s.delayHistory, tag)\n\t\t\tchanged = true\n\t\t}\n\t}\n\ts.access.Unlock()\n\tif changed {\n\t\ts.notifyUpdated()\n\t}\n}\n\nfunc (s *HistoryStorage) PrepareURLTestProbe(tag string, detour adapter.Outbound) (clearSeq uint64, detourEpoch uint64, ok bool) {\n\tif s == nil {\n\t\tif checker, has := detour.(interface{ CanURLTest() bool }); has && !checker.CanURLTest() {\n\t\t\treturn 0, 0, false\n\t\t}\n\t\tif ep, has := detour.(interface{ URLTestEpoch() uint64 }); has {\n\t\t\tdetourEpoch = ep.URLTestEpoch()\n\t\t}\n\t\treturn 0, detourEpoch, true\n\t}\n\ts.access.RLock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, exists := s.owners[tag]; !exists || owner != detour {\n\t\t\ts.access.RUnlock()\n\t\t\treturn 0, 0, false\n\t\t}\n\t}\n\tclearSeq = s.clearSeq[tag]\n\t_, hasHistory := s.delayHistory[tag]\n\tdisabled := false\n\tif checker, has := detour.(interface{ CanURLTest() bool }); has && !checker.CanURLTest() {\n\t\tdisabled = true\n\t}\n\tif ep, has := detour.(interface{ URLTestEpoch() uint64 }); has {\n\t\tdetourEpoch = ep.URLTestEpoch()\n\t}\n\ts.access.RUnlock()\n\tif disabled {\n\t\tif hasHistory {\n\t\t\ts.clearIfDisabled(tag, clearSeq, detourEpoch, detour)\n\t\t}\n\t\treturn 0, 0, false\n\t}\n\treturn clearSeq, detourEpoch, true\n}\n\nfunc (s *HistoryStorage) CommitURLTestProbe(tag string, clearSeq uint64, detourEpoch uint64, detour adapter.Outbound, history *adapter.URLTestHistory, failed bool, notify bool) bool {\n\tif s == nil {\n\t\treturn false\n\t}\n\ts.access.Lock()\n\tif s.owners != nil && detour != nil {\n\t\tif owner, ok := s.owners[tag]; !ok || owner != detour {\n\t\t\ts.access.Unlock()\n\t\t\treturn false\n\t\t}\n\t}\n\tif checker, ok := detour.(interface{ CanURLTest() bool }); ok && !checker.CanURLTest() {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif ep, ok := detour.(interface{ URLTestEpoch() uint64 }); ok && ep.URLTestEpoch() != detourEpoch {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif s.clearSeq[tag] != clearSeq {\n\t\ts.access.Unlock()\n\t\treturn false\n\t}\n\tif failed {\n\t\tnow := time.Now()\n\t\tif history != nil && !history.Time.IsZero() {\n\t\t\tif old, ok := s.delayHistory[tag]; ok && old != nil && old.Time.After(history.Time) {\n\t\t\t\ts.access.Unlock()\n\t\t\t\treturn false\n\t\t\t}\n\t\t\tnow = history.Time\n\t\t}\n\t\tif old, ok := s.delayHistory[tag]; ok && old != nil {\n\t\t\told.Delay = FailedDelay\n\t\t\told.Time = now\n\t\t} else {\n\t\t\ts.delayHistory[tag] = &adapter.URLTestHistory{Delay: FailedDelay, Time: now}\n\t\t}\n\t} else if history != nil {\n\t\tif old, ok := s.delayHistory[tag]; ok && old != nil {\n\t\t\tif !history.Time.IsZero() && old.Time.After(history.Time) {\n\t\t\t\ts.access.Unlock()\n\t\t\t\treturn false\n\t\t\t}\n\t\t\told.Delay = history.Delay\n\t\t\told.Time = history.Time\n\t\t} else {\n\t\t\tcopied := *history\n\t\t\ts.delayHistory[tag] = &copied\n\t\t}\n\t}\n\ts.access.Unlock()\n\tif notify {\n\t\ts.notifyUpdated()\n\t}\n\treturn true\n}\n\nfunc (s *HistoryStorage) DeleteURLTestHistory(tag string) {\n",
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
        modes_text = replace_once(
            modes_text,
            "func (g *URLTestGroup) penaltyFailoverDial(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, dialErr error) (conn net.Conn, ok bool) {\n\tif !isPathDeadDialError(dialErr) {\n\t\treturn nil, false\n\t}\n\tg.history.DeleteURLTestHistory(RealTag(failed, network))\n\tg.penaltyAdd(failed.Tag())\n\tg.maybeForceRetest()\n\tif ctx.Err() != nil { // the time is up: another try would fail at once, and be held against that member\n\t\treturn nil, false\n\t}\n\tfallback := g.fallbackFor(network, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback dial via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) || !E.IsClosedOrCanceled(err) { // not when the app canceled it\n\t\t\tg.history.DeleteURLTestHistory(RealTag(fallback, network))\n\t\t}\n\t\tif isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n\tg.penaltyReset(fallback.Tag())\n\tg.moveSelection(network, fallback)\n\treturn conn, true\n}\n",
            "func (g *URLTestGroup) penaltyFailoverDial(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, dialErr error) (conn net.Conn, ok bool) {\n\tfailedTag, failedTarget := realURLTestTarget(failed, network)\n\tclearSeq, detourEpoch := g.history.URLTestGeneration(failedTag, failedTarget)\n\tconn, ok, _ = g.penaltyFailoverDialAt(ctx, network, destination, failed, failedTag, failedTarget, clearSeq, detourEpoch, dialErr)\n\treturn conn, ok\n}\n\nfunc (g *URLTestGroup) penaltyFailoverDialAt(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, failedTag string, failedTarget adapter.Outbound, clearSeq uint64, detourEpoch uint64, dialErr error) (conn net.Conn, ok bool, primaryCommitted bool) {\n\tif !isPathDeadDialError(dialErr) {\n\t\treturn nil, false, false\n\t}\n\tprimaryCommitted = g.history.CommitURLTestProbe(failedTag, clearSeq, detourEpoch, failedTarget, nil, true, true)\n\tif primaryCommitted {\n\t\tg.penaltyAdd(failed.Tag())\n\t\tg.maybeForceRetest()\n\t}\n\tif ctx.Err() != nil { // the time is up: another try would fail at once, and be held against that member\n\t\treturn nil, false, primaryCommitted\n\t}\n\tfallback := g.fallbackFor(network, failed)\n\tif fallback == nil {\n\t\treturn nil, false, primaryCommitted\n\t}\n\tfallbackTag, fallbackTarget := realURLTestTarget(fallback, network)\n\tfallbackClearSeq, fallbackEpoch := g.history.URLTestGeneration(fallbackTag, fallbackTarget)\n\tconn, err := fallback.DialContext(ctx, network, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback dial via \", fallback.Tag()))\n\t\tcommitted := true\n\t\tif isPathDeadDialError(err) || !E.IsClosedOrCanceled(err) { // not when the app canceled it\n\t\t\tcommitted = g.history.CommitURLTestProbe(fallbackTag, fallbackClearSeq, fallbackEpoch, fallbackTarget, nil, true, true)\n\t\t}\n\t\tif committed && isPathDeadDialError(err) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false, primaryCommitted\n\t}\n\tg.penaltyReset(fallback.Tag())\n\tg.moveSelection(network, fallback)\n\treturn conn, true, primaryCommitted\n}\n",
            group_modes_go,
        )
        modes_text = replace_once(
            modes_text,
            "func (g *URLTestGroup) penaltyFailoverListen(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, listenErr error) (conn net.PacketConn, ok bool) {\n\tif !isPathDeadDialError(listenErr) {\n\t\treturn nil, false\n\t}\n\tg.history.DeleteURLTestHistory(RealTag(failed, N.NetworkUDP))\n\tg.penaltyAdd(failed.Tag())\n\tg.maybeForceRetest()\n\tif ctx.Err() != nil {\n\t\treturn nil, false\n\t}\n\tfallback := g.fallbackFor(N.NetworkUDP, failed)\n\tif fallback == nil {\n\t\treturn nil, false\n\t}\n\tconn, err := fallback.ListenPacket(ctx, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback listen via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) {\n\t\t\tg.history.DeleteURLTestHistory(RealTag(fallback, N.NetworkUDP))\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false\n\t}\n\tg.penaltyReset(fallback.Tag())\n\tg.moveSelection(N.NetworkUDP, fallback)\n\treturn conn, true\n}\n",
            "func (g *URLTestGroup) penaltyFailoverListen(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, listenErr error) (conn net.PacketConn, ok bool) {\n\tfailedTag, failedTarget := realURLTestTarget(failed, N.NetworkUDP)\n\tclearSeq, detourEpoch := g.history.URLTestGeneration(failedTag, failedTarget)\n\tconn, ok, _ = g.penaltyFailoverListenAt(ctx, destination, failed, failedTag, failedTarget, clearSeq, detourEpoch, listenErr)\n\treturn conn, ok\n}\n\nfunc (g *URLTestGroup) penaltyFailoverListenAt(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, failedTag string, failedTarget adapter.Outbound, clearSeq uint64, detourEpoch uint64, listenErr error) (conn net.PacketConn, ok bool, primaryCommitted bool) {\n\tif !isPathDeadDialError(listenErr) {\n\t\treturn nil, false, false\n\t}\n\tprimaryCommitted = g.history.CommitURLTestProbe(failedTag, clearSeq, detourEpoch, failedTarget, nil, true, true)\n\tif primaryCommitted {\n\t\tg.penaltyAdd(failed.Tag())\n\t\tg.maybeForceRetest()\n\t}\n\tif ctx.Err() != nil {\n\t\treturn nil, false, primaryCommitted\n\t}\n\tfallback := g.fallbackFor(N.NetworkUDP, failed)\n\tif fallback == nil {\n\t\treturn nil, false, primaryCommitted\n\t}\n\tfallbackTag, fallbackTarget := realURLTestTarget(fallback, N.NetworkUDP)\n\tfallbackClearSeq, fallbackEpoch := g.history.URLTestGeneration(fallbackTag, fallbackTarget)\n\tconn, err := fallback.ListenPacket(ctx, destination)\n\tif err != nil {\n\t\tg.logger.Error(E.Cause(err, \"fallback listen via \", fallback.Tag()))\n\t\tif isPathDeadDialError(err) && g.history.CommitURLTestProbe(fallbackTag, fallbackClearSeq, fallbackEpoch, fallbackTarget, nil, true, true) {\n\t\t\tg.penaltyAdd(fallback.Tag())\n\t\t\tg.maybeForceRetest()\n\t\t}\n\t\treturn nil, false, primaryCommitted\n\t}\n\tg.penaltyReset(fallback.Tag())\n\tg.moveSelection(N.NetworkUDP, fallback)\n\treturn conn, true, primaryCommitted\n}\n",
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
            "\tfailedAt map[string]time.Time //H: when each of deleted failed\n",
            "\tfailedAt map[string]time.Time //H: when each of deleted failed\n\tprobes   map[string]urlTestProbe\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\t\tfailedAt: make(map[string]time.Time), //H\n",
            "\t\tfailedAt: make(map[string]time.Time), //H\n\t\tprobes:   make(map[string]urlTestProbe),\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\thistory.UpdateURLTestHistory(testBatch.stored, testBatch.outdated()) //H: not a result newer than the failure\n",
            "\ttestBatch.commitHistory()\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\t\tdefault:\n\t\t\thistory := b.history.LoadURLTestHistory(tag)\n\t\t\tif !force && history != nil && time.Since(history.Time) < interval {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tb.checked[tag] = true\n\t\t\tb.batch.Go(tag, func() (any, error) {\n",
            "\t\tdefault:\n\t\t\tclearSeq, detourEpoch, ok := b.history.PrepareURLTestProbe(tag, detour)\n\t\t\tif !ok {\n\t\t\t\tb.checked[tag] = true\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\thistory := b.history.LoadURLTestHistory(tag)\n\t\t\tif !force && history != nil && time.Since(history.Time) < interval {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tb.checked[tag] = true\n\t\t\tb.access.Lock()\n\t\t\tb.probes[tag] = urlTestProbe{clearSeq: clearSeq, detourEpoch: detourEpoch, detour: detour}\n\t\t\tb.access.Unlock()\n\t\t\tb.batch.Go(tag, func() (any, error) {\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverDial(ctx, network, destination, outbound, err); ok { //H: one more try through the best other member, before upstream's check: it moves the selection without closing live connections\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\ts.group.history.DeleteURLTestHistory(RealTag(outbound, N.NetworkName(network)))\n\t\ts.PerformUpdateCheck()\n\t}\n",
            "\toutboundTag, target := realURLTestTarget(outbound, network)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.DialContext(ctx, network, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tconn, ok, primaryCommitted := s.group.penaltyFailoverDialAt(ctx, network, destination, outbound, outboundTag, target, clearSeq, detourEpoch, err)\n\tif ok { //H: one more try through the best other member, before upstream's check: it moves the selection without closing live connections\n\t\treturn s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) && (primaryCommitted || (!isPathDeadDialError(err) && s.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true))) {\n\t\ts.PerformUpdateCheck()\n\t}\n",
            group_urltest_go,
        )
        group_urltest_text = replace_once(
            group_urltest_text,
            "\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tif conn, ok := s.group.penaltyFailoverListen(ctx, destination, outbound, err); ok { //H: as DialContext\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) {\n\t\ts.group.history.DeleteURLTestHistory(RealTag(outbound, N.NetworkUDP))\n\t\ts.PerformUpdateCheck()\n\t}\n",
            "\toutboundTag, target := realURLTestTarget(outbound, N.NetworkUDP)\n\tclearSeq, detourEpoch := s.group.history.URLTestGeneration(outboundTag, target)\n\tconn, err := outbound.ListenPacket(ctx, destination)\n\tif err == nil {\n\t\ts.group.penaltyReset(outbound.Tag()) //H: proof of life\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil\n\t}\n\ts.logger.ErrorContext(ctx, err)\n\tconn, ok, primaryCommitted := s.group.penaltyFailoverListenAt(ctx, destination, outbound, outboundTag, target, clearSeq, detourEpoch, err)\n\tif ok { //H: as DialContext\n\t\treturn s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil //H\n\t} //H\n\tif !E.IsClosedOrCanceled(err) && (primaryCommitted || (!isPathDeadDialError(err) && s.group.history.CommitURLTestProbe(outboundTag, clearSeq, detourEpoch, target, nil, true, true))) {\n\t\ts.PerformUpdateCheck()\n\t}\n",
            group_urltest_go,
        )
        group_urltest_text += (
            "\ntype urlTestProbe struct {\n"
            "\tclearSeq    uint64\n"
            "\tdetourEpoch uint64\n"
            "\tdetour      adapter.Outbound\n"
            "}\n"
            "\nfunc (b *urlTestBatch) commitHistory() {\n"
            "\tb.access.Lock()\n"
            "\tdefer b.access.Unlock()\n"
            "\tfor _, tag := range b.deleted {\n"
            "\t\tprobe := b.probes[tag]\n"
            "\t\tif b.history.CommitURLTestProbe(tag, probe.clearSeq, probe.detourEpoch, probe.detour, &adapter.URLTestHistory{Time: b.failedAt[tag]}, true, false) {\n"
            "\t\t\tdelete(b.result, tag)\n"
            "\t\t}\n"
            "\t}\n"
            "\tfor tag, hist := range b.stored {\n"
            "\t\tprobe := b.probes[tag]\n"
            "\t\tif b.history.CommitURLTestProbe(tag, probe.clearSeq, probe.detourEpoch, probe.detour, hist, false, false) {\n"
            "\t\t\tb.result[tag] = hist.Delay\n"
            "\t\t} else if latest := b.history.LoadURLTestHistory(tag); latest != nil && latest.Delay != urltest.FailedDelay && latest.Time.After(hist.Time) {\n"
            "\t\t\tb.result[tag] = latest.Delay\n"
            "\t\t} else {\n"
            "\t\t\tdelete(b.result, tag)\n"
            "\t\t}\n"
            "\t}\n"
            "}\n"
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
            '\t"github.com/sagernet/sing-box/common/iponly"\n',
            '\t"github.com/sagernet/sing-box/common/iponly"\n\t"github.com/sagernet/sing-box/common/monitoring"\n',
            tailscale_endpoint_go,
        )
        endpoint_text, replaced = re.subn(
            r"^\tstarted[ \t]+atomic\.Bool\n",
            "\tstarted           atomic.Bool\n\turlTestEpoch      atomic.Uint64\n\turlTestAccess     sync.Mutex\n\tlastExitNodeID    string\n",
            endpoint_text,
            flags=re.M,
        )
        if replaced != 1:
            raise RuntimeError(f"Expected 1 occurrence of started field in {tailscale_endpoint_go}, found {replaced}")
        endpoint_text = replace_once(
            endpoint_text,
            "\tt.started.Store(true)\n\tscope.Add(func() error {\n\t\tt.started.Store(false)\n\t\treturn nil\n\t})\n",
            "\tt.started.Store(true)\n\tt.syncMonitoringState(!t.CanURLTest())\n\tgo t.watchExitNode(scope.Context())\n\tscope.Add(func() error {\n\t\tt.started.Store(false)\n\t\tt.urlTestEpoch.Add(1)\n\t\treturn nil\n\t})\n",
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            "\treturn t.client.SetExitNode(ctx, stableID)\n",
            "\terr := t.client.SetExitNode(ctx, stableID)\n\tif err == nil {\n\t\tt.syncMonitoringState(false)\n\t}\n\treturn err\n",
            tailscale_endpoint_go,
        )
        endpoint_text = replace_once(
            endpoint_text,
            '\terr := t.client.Logout(ctx)\n\tif err != nil {\n\t\treturn E.Cause(err, "tailscale logout")\n\t}\n\treturn nil\n',
            '\terr := t.client.Logout(ctx)\n\tif err != nil {\n\t\treturn E.Cause(err, "tailscale logout")\n\t}\n\tt.syncMonitoringState(false)\n\treturn nil\n',
            tailscale_endpoint_go,
        )
        endpoint_text += (
            "\nfunc (t *Endpoint) activeExitNodeID() string {\n"
            "\tif !t.started.Load() || t.client == nil {\n"
            '\t\treturn ""\n'
            "\t}\n"
            "\tsnapshot := t.client.Snapshot()\n"
            "\tif snapshot == nil || snapshot.ExitNode == nil {\n"
            '\t\treturn ""\n'
            "\t}\n"
            '\treturn cmp.Or(snapshot.ExitNode.StableID, "active")\n'
            "}\n"
            "\nfunc (t *Endpoint) CanURLTest() bool {\n"
            '\treturn t.activeExitNodeID() != ""\n'
            "}\n"
            "\nfunc (t *Endpoint) URLTestEpoch() uint64 {\n"
            "\treturn t.urlTestEpoch.Load()\n"
            "}\n"
            "\nfunc (t *Endpoint) syncMonitoringState(forceNotify bool) {\n"
            "\tt.urlTestAccess.Lock()\n"
            "\texitNodeID := t.activeExitNodeID()\n"
            "\tchanged := exitNodeID != t.lastExitNodeID\n"
            "\tt.lastExitNodeID = exitNodeID\n"
            "\tif !changed && !forceNotify {\n"
            "\t\tt.urlTestAccess.Unlock()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tt.urlTestEpoch.Add(1)\n"
            "\tt.urlTestAccess.Unlock()\n"
            "\tif monitor := monitoring.Get(t.ctx); monitor != nil {\n"
            "\t\tmonitor.ResetURLTestFor(t)\n"
            "\t}\n"
            "}\n"
            "\nfunc (t *Endpoint) watchExitNode(ctx context.Context) {\n"
            "\tfor {\n"
            "\t\tsnapshot := t.client.Snapshot()\n"
            "\t\tt.syncMonitoringState(false)\n"
            "\t\tselect {\n"
            "\t\tcase <-ctx.Done():\n"
            "\t\t\treturn\n"
            "\t\tcase <-snapshot.Changed:\n"
            "\t\t}\n"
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

if monitoring_registry_go.is_file():
    registry_text = monitoring_registry_go.read_text()
    if "state.resetSeq = old.resetSeq + 1" not in registry_text:
        registry_text = replace_once(
            registry_text,
            "\t\t\t} else {\n\t\t\t\tstate.history = old.history\n",
            "\t\t\t} else {\n\t\t\t\tstate.resetSeq = old.resetSeq + 1\n\t\t\t\tstate.history = old.history\n",
            monitoring_registry_go,
        )
        registry_text = replace_once(
            registry_text,
            "\t\t} else if _, isGroup := outbound.(adapter.OutboundGroup); !isGroup {\n",
            "\t\t} else if _, isGroup := outbound.(adapter.OutboundGroup); !isGroup && canURLTest(outbound) {\n",
            monitoring_registry_go,
        )
    if "m.resetAccess.Lock()" not in registry_text:
        registry_text = replace_once(
            registry_text,
            "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n\tcarryLate(previous, registry)\n",
            "func (m *OutboundMonitoring) Reload() error {\n\tm.reloadAccess.Lock()\n\tdefer m.reloadAccess.Unlock()\n\tm.resetAccess.Lock()\n\tprevious := m.reg()\n\tregistry, err := m.buildRegistry(previous)\n\tif err != nil {\n\t\tm.resetAccess.Unlock()\n\t\treturn err\n\t}\n\tm.registry.Store(registry)\n\tcarryLate(previous, registry)\n\tclearedDisabled := m.purgeDisabledLocked(previous, registry)\n\tm.resetAccess.Unlock()\n\tif clearedDisabled {\n\t\tif notifier, ok := m.history.(interface{ NotifyUpdated() }); ok {\n\t\t\tnotifier.NotifyUpdated()\n\t\t}\n\t\tif m.cache != nil && m.cacheDirty.Load() {\n\t\t\t_ = m.saveHistory()\n\t\t}\n\t}\n",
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
        settle_text = replace_once(
            settle_text,
            "\trecorded := m.withCurrent(state, func(current *outboundState) {\n\t\tif err != nil {\n\t\t\tcurrent.answeredConn.Store(false)\n\t\t}\n\t\tm.applyResult(outcome)\n\t})\n\tif !recorded { // a reload removed or replaced it: this is the old instance's result\n\t\tm.handResult(task, outcome)\n\t\treturn\n\t}\n",
            "\tapplied := false\n\trecorded := m.withCurrent(state, func(current *outboundState) {\n\t\tapplied = m.applyResult(outcome) != nil\n\t})\n\tif !recorded || !applied {\n\t\toutcome.history = adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}\n\t\toutcome.err = errNotRegistered\n\t\tm.handResult(task, outcome)\n\t\treturn\n\t}\n",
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
            "func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {\n"
            "\tq := &m.ipWaiting\n"
            "\tif m.pause != nil && m.pause.IsDevicePaused() {\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tq.access.Lock()\n"
            "\tif q.asleep || m.ctx.Err() != nil {\n"
            "\t\tq.access.Unlock()\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif q.awake == nil {\n"
            "\t\tq.awake, q.cancel = context.WithCancel(m.ctx)\n"
            "\t}\n"
            "\tctx := q.awake\n"
            "\tif !due {\n"
            "\t\tq.access.Unlock()\n"
            "\t\tm.learnServerIpInfo(ctx, tag, out, nil)\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tlookup := ipLookup{ctx, tag, out}\n"
            "\t_, running := m.ipLookingUp.LoadOrStore(out.outbound, ctx)\n"
            "\tqueued := !running && q.add(m.ipLookups, lookup)\n"
            "\tq.access.Unlock()\n"
            "\tif running || queued {\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tgo m.runIpLookup(lookup, hold)\n"
            "}\n",
            "func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {\n"
            "\tout.mu.Lock()\n"
            "\tseq := out.resetSeq\n"
            "\tout.mu.Unlock()\n"
            "\tm.learnIpInfoAt(tag, out, seq, due, hold)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) learnIpInfoAt(tag string, out *outboundState, seq uint64, due bool, hold func()) {\n"
            "\tif !canURLTest(out.outbound) || (m.pause != nil && m.pause.IsDevicePaused()) {\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tq := &m.ipWaiting\n"
            "\tq.access.Lock()\n"
            "\tif q.asleep || m.ctx.Err() != nil {\n"
            "\t\tq.access.Unlock()\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif q.awake == nil {\n"
            "\t\tq.awake, q.cancel = context.WithCancel(m.ctx)\n"
            "\t}\n"
            "\tctx := q.awake\n"
            "\tif !due {\n"
            "\t\tq.access.Unlock()\n"
            "\t\tm.learnServerIpInfoAt(ctx, tag, out, seq, nil)\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tlookup := ipLookup{ctx, tag, out, seq}\n"
            "\ttoken := ipLookupToken{ctx: ctx, seq: seq}\n"
            "\trunning := false\n"
            "\tfor {\n"
            "\t\tprev, loaded := m.ipLookingUp.LoadOrStore(out.outbound, token)\n"
            "\t\tif !loaded {\n"
            "\t\t\tbreak\n"
            "\t\t}\n"
            "\t\tif prevToken, ok := prev.(ipLookupToken); ok && prevToken.ctx == ctx && prevToken.seq >= seq {\n"
            "\t\t\trunning = true\n"
            "\t\t\tbreak\n"
            "\t\t}\n"
            "\t\tif m.ipLookingUp.CompareAndSwap(out.outbound, prev, token) {\n"
            "\t\t\tbreak\n"
            "\t\t}\n"
            "\t}\n"
            "\tqueued := !running && q.add(m.ipLookups, lookup)\n"
            "\tq.access.Unlock()\n"
            "\tif running || queued {\n"
            "\t\thold()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tgo m.runIpLookup(lookup, hold)\n"
            "}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "type ipLookup struct {\n\tctx context.Context\n\ttag string\n\tout *outboundState\n}\n",
            "type ipLookup struct {\n\tctx context.Context\n\ttag string\n\tout *outboundState\n\tseq uint64\n}\n\ntype ipLookupToken struct {\n\tctx context.Context\n\tseq uint64\n}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) runIpLookup(lookup ipLookup, hold func()) {\n"
            "\tdefer hold()\n"
            "\ttag, out := lookup.tag, lookup.out\n"
            "\tinfo := m.lookUpExit(lookup.ctx, tag, out)\n"
            "\tm.ipLookingUp.CompareAndDelete(out.outbound, lookup.ctx)\n"
            "\tif lookup.ctx.Err() != nil {\n"
            "\t\tinfo = nil\n"
            "\t}\n"
            "\tif info != nil {\n"
            "\t\tm.recordExitIpInfo(lookup.ctx, tag, out, info)\n"
            "\t}\n"
            "\tm.nextIpLookup()\n"
            "\tif info != nil {\n"
            "\t\tm.saveLateIpInfo()\n"
            "\t}\n"
            "\tif lookup.ctx.Err() != nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif !m.registeredNow(tag, out) {\n"
            "\t\treturn // a hot reload meanwhile replaced it: the server to learn is the new one's\n"
            "\t}\n"
            "\tm.learnServerIpInfo(lookup.ctx, tag, out, info) // the exit tells whether the server is it; held still\n"
            "}\n",
            "func (m *OutboundMonitoring) runIpLookup(lookup ipLookup, hold func()) {\n"
            "\tdefer hold()\n"
            "\ttag, out, seq := lookup.tag, lookup.out, lookup.seq\n"
            "\ttoken := ipLookupToken{ctx: lookup.ctx, seq: seq}\n"
            "\tinfo := m.lookUpExitAt(lookup.ctx, tag, out, seq)\n"
            "\tm.ipLookingUp.CompareAndDelete(out.outbound, token)\n"
            "\tif lookup.ctx.Err() != nil {\n"
            "\t\tinfo = nil\n"
            "\t}\n"
            "\trecorded := false\n"
            "\tif info != nil {\n"
            "\t\trecorded = m.recordExitIpInfoAt(lookup.ctx, tag, out, seq, info)\n"
            "\t} else {\n"
            "\t\trecorded = m.currentAt(tag, out, seq)\n"
            "\t}\n"
            "\tm.nextIpLookup()\n"
            "\tif info != nil && recorded {\n"
            "\t\tm.saveLateIpInfo()\n"
            "\t}\n"
            "\tif lookup.ctx.Err() != nil || !recorded {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tm.learnServerIpInfoAt(lookup.ctx, tag, out, seq, info) // the exit tells whether the server is it; held still\n"
            "}\n",
            monitoring_exit_ip_go,
        )
        acquire_call = (
            "adapter.AcquireOutbound(m.ctx, lookup.out.outbound)"
            if "adapter.AcquireOutbound(m.ctx," in exit_ip_text
            else "adapter.AcquireOutbound(lookup.out.outbound)"
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "\t\tif lookup.ctx.Err() == nil && m.registeredNow(lookup.tag, lookup.out) {\n"
            f"\t\t\tgo m.runIpLookup(lookup, {acquire_call})\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tm.ipLookingUp.CompareAndDelete(lookup.out.outbound, lookup.ctx) // closed, asleep or replaced while it waited\n",
            "\t\tif lookup.ctx.Err() == nil && m.currentAt(lookup.tag, lookup.out, lookup.seq) {\n"
            f"\t\t\tgo m.runIpLookup(lookup, {acquire_call})\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tm.ipLookingUp.CompareAndDelete(lookup.out.outbound, ipLookupToken{ctx: lookup.ctx, seq: lookup.seq}) // closed, asleep or replaced while it waited\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) registeredNow(tag string, out *outboundState) bool {\n"
            "\tstate, registered := m.reg().outbounds[tag]\n"
            "\treturn registered && state.outbound == out.outbound\n"
            "}\n",
            "func (m *OutboundMonitoring) currentAt(tag string, out *outboundState, seq uint64) bool {\n"
            "\tstate, registered := m.reg().outbounds[tag]\n"
            "\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil || !canURLTest(state.outbound) {\n"
            "\t\treturn false\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tsame := state.resetSeq == seq\n"
            "\tstate.mu.Unlock()\n"
            "\treturn same\n"
            "}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) lookUpExit(parent context.Context, tag string, out *outboundState) *ipinfo.IpInfo {\n"
            "\tctx, cancel := context.WithTimeout(parent, ipinfo.LookupTries*m.timeoutFactor(out.outbound)*m.urlTestTimeout)\n",
            "func (m *OutboundMonitoring) lookUpExit(parent context.Context, tag string, out *outboundState) *ipinfo.IpInfo {\n"
            "\tout.mu.Lock()\n"
            "\tseq := out.resetSeq\n"
            "\tout.mu.Unlock()\n"
            "\treturn m.lookUpExitAt(parent, tag, out, seq)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) lookUpExitAt(parent context.Context, tag string, out *outboundState, seq uint64) *ipinfo.IpInfo {\n"
            "\tif !m.currentAt(tag, out, seq) {\n"
            "\t\treturn nil\n"
            "\t}\n"
            "\tctx, cancel := context.WithTimeout(parent, ipinfo.LookupTries*m.timeoutFactor(out.outbound)*m.urlTestTimeout)\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "func (m *OutboundMonitoring) recordExitIpInfo(ctx context.Context, tag string, out *outboundState, info *ipinfo.IpInfo) {\n"
            "\t// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and\n"
            "\t// what is written to the old one is lost\n"
            "\tstate, registered := m.reg().outbounds[tag]\n"
            "\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil {\n"
            "\t\treturn // removed or replaced meanwhile: the answer is about the old one's exit\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\t// Sleep cancels this context before wake can start a newer lookup.\n"
            "\tif ctx.Err() != nil {\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\treturn\n"
            "\t}\n",
            "func (m *OutboundMonitoring) recordExitIpInfo(ctx context.Context, tag string, out *outboundState, info *ipinfo.IpInfo) {\n"
            "\tstate, registered := m.reg().outbounds[tag]\n"
            "\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tseq := state.resetSeq\n"
            "\tstate.mu.Unlock()\n"
            "\tm.recordExitIpInfoAt(ctx, tag, out, seq, info)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) recordExitIpInfoAt(ctx context.Context, tag string, out *outboundState, seq uint64, info *ipinfo.IpInfo) bool {\n"
            "\tm.resetAccess.RLock()\n"
            "\tresetLocked := true\n"
            "\tdefer func() {\n"
            "\t\tif resetLocked {\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t}\n"
            "\t}()\n"
            "\t// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and\n"
            "\t// what is written to the old one is lost\n"
            "\tstate, registered := m.reg().outbounds[tag]\n"
            "\tif !registered || state.outbound != out.outbound || m.ctx.Err() != nil || !canURLTest(state.outbound) {\n"
            "\t\treturn false // removed or replaced meanwhile: the answer is about the old one's exit\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\t// Sleep cancels this context before wake can start a newer lookup.\n"
            "\tif ctx.Err() != nil || state.resetSeq != seq {\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\treturn false\n"
            "\t}\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "\tgroupTags := state.groupTags\n\thistory := state.history\n\tstate.mu.Unlock()\n\tm.cacheDirty.Store(true)\n",
            "\tgroupTags := state.groupTags\n\thistory := state.history\n\tstate.mu.Unlock()\n\tresetLocked = false\n\tm.resetAccess.RUnlock()\n\tm.cacheDirty.Store(true)\n",
            monitoring_exit_ip_go,
        )
        exit_ip_text = replace_once(
            exit_ip_text,
            "\tm.keepTopPlaceLearned(tag, out.outbound, history)\n}\n",
            "\tm.keepTopPlaceLearned(tag, out.outbound, history)\n\treturn true\n}\n",
            monitoring_exit_ip_go,
        )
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
        failure_check_text = replace_once(
            failure_check_text,
            'func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {\n'
            "\tif err == nil {\n"
            "\t\tif state := m.getState(outboundTag); state != nil {\n"
            "\t\t\tif !state.answeredConn.Load() {\n"
            "\t\t\t\tstate.answeredConn.Store(true) // see asksAgain\n"
            "\t\t\t}\n"
            "\t\t\tm.wayAnswered(state)\n"
            "\t\t}\n"
            "\t\tm.outageAnswered(outboundTag)\n"
            "\t}\n"
            "\tm.siteFailures.observe(outboundTag, destination, err, time.Now())\n"
            "\tif err == nil && !m.answersOnlyPing(destination) {\n"
            "\t\tif state := m.getState(outboundTag); state != nil {\n"
            "\t\t\tstate.dropWaiting() // it works: no test for the failures before\n"
            "\t\t}\n"
            "\t}\n"
            "\tcheck := m.failureCheck.Load()\n"
            '\tif check == nil || outboundTag == "" {\n'
            "\t\treturn\n"
            "\t}\n"
            "\tif err == nil {\n"
            "\t\tm.answered.add(destination)\n"
            "\t\tif m.answersOnlyPing(destination) {\n"
            "\t\t\treturn // no more than its URL test says\n"
            "\t\t}\n"
            "\t\tif state := m.getState(outboundTag); state != nil && state.failedSites.Load() != nil {\n"
            "\t\t\tstate.failedSites.Store(nil)\n"
            "\t\t}\n"
            "\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n"
            "\t\t\tm.dialFailures.Delete(outboundTag)\n"
            "\t\t}\n"
            "\t\treturn\n"
            "\t}\n",
            'func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {\n'
            '\tif outboundTag == "" {\n'
            "\t\treturn\n"
            "\t}\n"
            "\tcheck := m.failureCheck.Load()\n"
            "\tonlyPing := err == nil && m.answersOnlyPing(destination)\n"
            "\tm.resetAccess.RLock()\n"
            "\tstate := m.getState(outboundTag)\n"
            "\tif state != nil && !canURLTest(state.outbound) {\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif err == nil {\n"
            "\t\tif state != nil && !state.answeredConn.Load() {\n"
            "\t\t\tstate.answeredConn.Store(true) // see asksAgain\n"
            "\t\t}\n"
            "\t\tif check != nil && !onlyPing {\n"
            "\t\t\tif state != nil && state.failedSites.Load() != nil {\n"
            "\t\t\t\tstate.failedSites.Store(nil)\n"
            "\t\t\t}\n"
            "\t\t\tif _, counted := m.dialFailures.Load(outboundTag); counted {\n"
            "\t\t\t\tm.dialFailures.Delete(outboundTag)\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}\n"
            "\tm.resetAccess.RUnlock()\n"
            "\tif err == nil {\n"
            "\t\tif state != nil {\n"
            "\t\t\tm.wayAnswered(state)\n"
            "\t\t}\n"
            "\t\tm.outageAnswered(outboundTag)\n"
            "\t}\n"
            "\tm.siteFailures.observe(outboundTag, destination, err, time.Now())\n"
            "\tif err == nil && !onlyPing && state != nil {\n"
            "\t\tstate.dropWaiting() // it works: no test for the failures before\n"
            "\t}\n"
            "\tif check == nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif err == nil {\n"
            "\t\tm.answered.add(destination)\n"
            "\t\treturn\n"
            "\t}\n",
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
            "\tif m.Parked(outboundTag) || needProof && !comparable {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tlast, fromCache := state.history, state.from_cache\n"
            "\tif state.tentative { // a staged test's early miss: the last result is the confirmed one\n"
            "\t\tlast, fromCache = state.confirmed, state.confirmed.IsFromCache\n"
            "\t}\n"
            "\tsince := time.Since(last.Time)\n"
            "\tswitch {\n"
            "\tcase !Worked(last.Delay, fromCache):\n"
            "\t\tstate.mu.Unlock()\n"
            '\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")\n'
            "\t\treturn\n"
            "\tcase state.testing:\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\treturn // the running test tells\n"
            "\tcase time.Since(state.failureChecked) < check.minInterval:\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\treturn\n"
            "\tcase since < check.minInterval && !needProof:\n"
            "\t\tif !comparable {\n"
            "\t\t\tstate.mu.Unlock()\n"
            '\t\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")\n'
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tneedProof = true\n"
            "\t}\n"
            "\tstate.failureChecked = time.Now()\n"
            "\tstate.mu.Unlock()\n",
            "\tif !canURLTest(state.outbound) || m.Parked(outboundTag) || needProof && !comparable {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tm.resetAccess.RLock()\n"
            "\tif current := m.getState(outboundTag); current != state || !canURLTest(state.outbound) {\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\treturn\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tlast, fromCache := state.history, state.from_cache\n"
            "\tif state.tentative { // a staged test's early miss: the last result is the confirmed one\n"
            "\t\tlast, fromCache = state.confirmed, state.confirmed.IsFromCache\n"
            "\t}\n"
            "\tsince := time.Since(last.Time)\n"
            "\tswitch {\n"
            "\tcase !Worked(last.Delay, fromCache):\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\tm.resetAccess.RUnlock()\n"
            '\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")\n'
            "\t\treturn\n"
            "\tcase state.testing:\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\treturn // the running test tells\n"
            "\tcase time.Since(state.failureChecked) < check.minInterval:\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\treturn\n"
            "\tcase since < check.minInterval && !needProof:\n"
            "\t\tif !comparable {\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            '\t\t\tm.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")\n'
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tneedProof = true\n"
            "\t}\n"
            "\tresetSeq := state.resetSeq\n"
            "\texpected := state.outbound\n"
            "\tstate.failureChecked = time.Now()\n"
            "\tstate.mu.Unlock()\n"
            "\tm.resetAccess.RUnlock()\n",
            monitoring_failure_check_go,
        )
        failure_check_text = replace_once(
            failure_check_text,
            "\ttask := &testTask{\n"
            "\t\toutboundTag: outboundTag,\n"
            "\t\tcycleID:     m.cycleSeq.Load(),\n"
            "\t\tpriority:    true,\n"
            '\t\treason:      "failure check: " + reason,\n'
            "\t\tsites:       sites,\n"
            "\t\tneedProof:   needProof,\n"
            "\t}\n",
            "\ttask := &testTask{\n"
            "\t\tresetSeq:    resetSeq,\n"
            "\t\thasResetSeq: true,\n"
            "\t\texpected:    expected,\n"
            "\t\toutboundTag: outboundTag,\n"
            "\t\tcycleID:     m.cycleSeq.Load(),\n"
            "\t\tpriority:    true,\n"
            '\t\treason:      "failure check: " + reason,\n'
            "\t\tsites:       sites,\n"
            "\t\tneedProof:   needProof,\n"
            "\t}\n",
            monitoring_failure_check_go,
        )
        monitoring_failure_check_go.write_text(failure_check_text)

monitoring_server_ip_go = Path("common/monitoring/h_server_ipinfo.go")
if monitoring_server_ip_go.is_file():
    server_ip_text = monitoring_server_ip_go.read_text()
    if "func (m *OutboundMonitoring) learnServerIpInfoAt(" not in server_ip_text:
        server_ip_text = replace_once(
            server_ip_text,
            'func (m *OutboundMonitoring) learnServerIpInfo(parent context.Context, tag string, out *outboundState, exit *ipinfo.IpInfo) {\n'
            '\tif parent.Err() != nil || adapter.ServerAddress(m.outboundManager, tag) == "" {\n',
            "func (m *OutboundMonitoring) learnServerIpInfo(parent context.Context, tag string, out *outboundState, exit *ipinfo.IpInfo) {\n"
            "\tout.mu.Lock()\n"
            "\tseq := out.resetSeq\n"
            "\tout.mu.Unlock()\n"
            "\tm.learnServerIpInfoAt(parent, tag, out, seq, exit)\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) learnServerIpInfoAt(parent context.Context, tag string, out *outboundState, seq uint64, exit *ipinfo.IpInfo) {\n"
            '\tif parent.Err() != nil || !canURLTest(out.outbound) || adapter.ServerAddress(m.outboundManager, tag) == "" {\n',
            monitoring_server_ip_go,
        )
        server_ip_text = replace_once(
            server_ip_text,
            "\t\tstate, registered := m.reg().outbounds[tag]\n"
            "\t\tif !registered || state.outbound != out.outbound {\n"
            "\t\t\treturn // removed or replaced meanwhile: the answer is about the old one's server\n"
            "\t\t}\n"
            "\t\tstate.mu.Lock()\n"
            "\t\tif parent.Err() != nil {\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\treturn\n"
            "\t\t}\n",
            "\t\tm.resetAccess.RLock()\n"
            "\t\tresetLocked := true\n"
            "\t\tdefer func() {\n"
            "\t\t\tif resetLocked {\n"
            "\t\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\t}\n"
            "\t\t}()\n"
            "\t\tstate, registered := m.reg().outbounds[tag]\n"
            "\t\tif !registered || state.outbound != out.outbound || !canURLTest(state.outbound) {\n"
            "\t\t\treturn // removed or replaced meanwhile: the answer is about the old one's server\n"
            "\t\t}\n"
            "\t\tstate.mu.Lock()\n"
            "\t\tif parent.Err() != nil || state.resetSeq != seq {\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\treturn\n"
            "\t\t}\n",
            monitoring_server_ip_go,
        )
        server_ip_text = replace_once(
            server_ip_text,
            "\t\tgroupTags := state.groupTags\n\t\thistory := state.history\n\t\tstate.mu.Unlock()\n\t\tm.cacheDirty.Store(true)\n",
            "\t\tgroupTags := state.groupTags\n\t\thistory := state.history\n\t\tstate.mu.Unlock()\n\t\tresetLocked = false\n\t\tm.resetAccess.RUnlock()\n\t\tm.cacheDirty.Store(true)\n",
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
            "\t\t\tresults[i], took[i], busy, through[i] = m.transferOf(ctx, tag, plan)\n",
            "\t\t\tresults[i], took[i], busy, through[i], seqs[i] = m.transferOfAt(ctx, tag, plan)\n",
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
            "func (m *OutboundMonitoring) transferOf(parent context.Context, tag string, plan *transferPlan) (result transferResult, took time.Duration, busy time.Duration, through adapter.Outbound) {\n"
            "\tstate := m.getState(tag)\n"
            "\tif state == nil {\n"
            "\t\treturn transferUnknown, 0, 0, nil\n"
            "\t}\n",
            "func (m *OutboundMonitoring) transferOf(parent context.Context, tag string, plan *transferPlan) (result transferResult, took time.Duration, busy time.Duration, through adapter.Outbound) {\n"
            "\tresult, took, busy, through, _ = m.transferOfAt(parent, tag, plan)\n"
            "\treturn result, took, busy, through\n"
            "}\n"
            "\nfunc (m *OutboundMonitoring) transferOfAt(parent context.Context, tag string, plan *transferPlan) (result transferResult, took time.Duration, busy time.Duration, through adapter.Outbound, seq uint64) {\n"
            "\tstate := m.getState(tag)\n"
            "\tif state == nil || !canURLTest(state.outbound) {\n"
            "\t\treturn transferUnknown, 0, 0, nil, 0\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tseq = state.resetSeq\n"
            "\tstate.mu.Unlock()\n"
            "\tisCurrent := func() bool {\n"
            "\t\tcurrent := m.getState(tag)\n"
            "\t\tif current == nil || current.outbound != state.outbound || m.ctx.Err() != nil || !canURLTest(current.outbound) {\n"
            "\t\t\treturn false\n"
            "\t\t}\n"
            "\t\tcurrent.mu.Lock()\n"
            "\t\tsame := current.resetSeq == seq\n"
            "\t\tcurrent.mu.Unlock()\n"
            "\t\treturn same\n"
            "\t}\n"
            "\tif !isCurrent() {\n"
            "\t\treturn transferUnknown, 0, 0, nil, 0\n"
            "\t}\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\tfor _, endpoint := range plan.endpoints {\n\t\tctx, cancel := context.WithTimeout(parent, timeout)\n",
            "\tfor _, endpoint := range plan.endpoints {\n\t\tif !isCurrent() {\n\t\t\treturn transferUnknown, 0, busy, nil, 0\n\t\t}\n\t\tctx, cancel := context.WithTimeout(parent, timeout)\n",
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            '\t\tif err == nil {\n\t\t\tm.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " passed in ", took)\n\t\t\treturn transferPassed, took, busy, state.outbound\n\t\t}\n',
            '\t\tif err == nil {\n\t\t\tm.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " passed in ", took)\n\t\t\treturn transferPassed, took, busy, state.outbound, seq\n\t\t}\n',
            monitoring_transfer_go,
        )
        transfer_text = replace_once(
            transfer_text,
            "\treturn result, 0, busy, state.outbound\n}\n",
            "\treturn result, 0, busy, state.outbound, seq\n}\n",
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
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tif transfer != nil && !*transfer && (known == nil || *known) {\n",
            "\tgroupTags := state.groupTags\n\tstate.mu.Unlock()\n\tresetLocked = false\n\tm.resetAccess.RUnlock()\n\tif transfer != nil && !*transfer && (known == nil || *known) {\n",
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
            'func (m *OutboundMonitoring) dropCheck(task *testTask, state *outboundState) {\n\tm.logger.Info("MONITORING ", task.outboundTag, ": failed its test, as the others did: the network\'s, kept")\n\tm.withCurrent(state, func(current *outboundState) {\n\t\tcurrent.mu.Lock()\n\t\tcurrent.priorityQueued = false\n\t\tif current.tentative { // a notice is no result either\n\t\t\tcurrent.history = current.confirmed\n\t\t\tcurrent.history.IsFromCache = false\n\t\t\tcurrent.tentative = false\n\t\t}\n\t\tgroupTags := current.groupTags\n\t\tcurrent.mu.Unlock()\n\t\tm.emitGroupEvent(groupTags)\n\t})\n\tm.abandon(task, errNothingProved)\n}\n',
            'func (m *OutboundMonitoring) dropCheck(task *testTask, state *outboundState) {\n\tif task.settled.Load() {\n\t\treturn\n\t}\n\tm.logger.Info("MONITORING ", task.outboundTag, ": failed its test, as the others did: the network\'s, kept")\n\tvar groupTags []string\n\tm.resetAccess.RLock()\n\tif current := m.getState(task.outboundTag); current != nil && current.outbound == state.outbound && canURLTest(current.outbound) {\n\t\tcurrent.mu.Lock()\n\t\tif !task.settled.Load() && task.resetSeq == current.resetSeq {\n\t\t\tcurrent.priorityQueued = false\n\t\t\tif current.tentative { // a notice is no result either\n\t\t\t\tcurrent.history = current.confirmed\n\t\t\t\tcurrent.history.IsFromCache = false\n\t\t\t\tcurrent.tentative = false\n\t\t\t}\n\t\t\tgroupTags = current.groupTags\n\t\t}\n\t\tcurrent.mu.Unlock()\n\t}\n\tm.resetAccess.RUnlock()\n\tif len(groupTags) > 0 {\n\t\tm.emitGroupEvent(groupTags)\n\t}\n\tm.abandon(task, errNothingProved)\n}\n',
            monitoring_failure_proof_go,
        )
        monitoring_failure_proof_go.write_text(failure_proof_text)

monitoring_outage_go = Path("common/monitoring/h_outage.go")
if monitoring_outage_go.is_file():
    outage_text = monitoring_outage_go.read_text()
    if "canURLTest(state.outbound)" not in outage_text:
        outage_text = replace_once(
            outage_text,
            "\treturn !isGroup && state.outbound.Type() != C.TypeDirect\n",
            "\treturn !isGroup && state.outbound.Type() != C.TypeDirect && canURLTest(state.outbound)\n",
            monitoring_outage_go,
        )
        monitoring_outage_go.write_text(outage_text)

monitoring_read_history_go = Path("common/monitoring/h_read_history.go")
if monitoring_read_history_go.is_file():
    read_history_text = monitoring_read_history_go.read_text()
    if "!canURLTest(state.outbound)" not in read_history_text:
        read_history_text = replace_once(
            read_history_text,
            "\tstate, known := registry.outbounds[outboundTag]\n"
            "\tif !known {\n"
            "\t\treturn false\n"
            "\t}\n"
            "\tif !m.readUrlTest(outboundTag, history) {\n",
            "\tstate, known := registry.outbounds[outboundTag]\n"
            "\tif !known {\n"
            "\t\treturn false\n"
            "\t}\n"
            "\tif !canURLTest(state.outbound) {\n"
            "\t\t*history = adapter.URLTestHistory{}\n"
            "\t\treturn true\n"
            "\t}\n"
            "\tif !m.readUrlTest(outboundTag, history) {\n",
            monitoring_read_history_go,
        )
        read_history_text = replace_once(
            read_history_text,
            "\tstate.mu.Lock()\n"
            "\tdefer state.mu.Unlock()\n",
            "\tif !canURLTest(state.outbound) {\n"
            "\t\t*history = adapter.URLTestHistory{}\n"
            "\t\treturn true\n"
            "\t}\n"
            "\tstate.mu.Lock()\n"
            "\tdefer state.mu.Unlock()\n",
            monitoring_read_history_go,
        )
        monitoring_read_history_go.write_text(read_history_text)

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
        has_test_url = "state.testURL = m.currentURL()" in monitoring_text
        if has_test_url:
            old_test_url_guard = (
                "\t\tif state.testURL != m.currentURL() { // but not one against another URL\n"
                "\t\t\tgo m.testAfter(state.testDone, task)\n"
                "\t\t\tstate.mu.Unlock()\n"
                "\t\t\treturn\n"
                "\t\t}\n"
            )
            old_test_url_assign = "\tstate.testURL = m.currentURL()       //H\n"
            prev_same_url_decl = "\t\t\tvar sameURL bool\n"
            prev_same_url_read = "\t\t\t\tsameURL = prev.testURL == m.currentURL()\n"
            prev_same_url_guard = (
                "\t\t\t\tif !sameURL {\n"
                "\t\t\t\t\tgo m.testAfter(prevDone, task)\n"
                "\t\t\t\t\treturn\n"
                "\t\t\t\t}\n"
            )
            start_test_url = "\t\t\tstate.testURL = m.currentURL()       //H\n"
            join_same_url_read = (
                "\t\t\tdone := state.testDone\n"
                "\t\t\tsameURL := state.testURL == m.currentURL()\n"
            )
            join_same_url_guard = (
                "\t\t\tif !sameURL {\n"
                "\t\t\t\tgo m.testAfter(done, task)\n"
                "\t\t\t\treturn\n"
                "\t\t\t}\n"
            )
        else:
            old_test_url_guard = ""
            old_test_url_assign = ""
            prev_same_url_decl = ""
            prev_same_url_read = ""
            prev_same_url_guard = ""
            start_test_url = ""
            join_same_url_read = ""
            join_same_url_guard = ""
        old_execute_task = (
            "\tstate := m.reg().outbounds[task.outboundTag]\n"
            "\tif state == nil {\n"
            "\t\tm.abandon(task, errNotRegistered) //H: a reload removed it while it was queued; see abandon\n"
            "\t\treturn\n"
            "\t}\n\n"
            "\tstate.mu.Lock()\n"
            "\tif state.testing { //H: a test of it runs: its result is this one's, see joinRunningTest\n"
            + old_test_url_guard
            + "\t\tstate.mu.Unlock()\n"
            "\t\tif task.priority {\n"
            "\t\t\tm.joinRunningTest(task, state)\n"
            "\t\t} else {\n"
            "\t\t\tgo m.joinRunningTest(task, state) // the worker is not held for the running test\n"
            "\t\t}\n"
            "\t\treturn\n"
            "\t}\n"
            "\tstate.testing = true\n"
            "\tstate.testDone = make(chan struct{}) //H\n"
            + old_test_url_assign
            + "\tstate.mu.Unlock()\n"
        )
        join_state_block = (
            "\t\tif state.testResetSeq == task.resetSeq {\n"
            + join_same_url_read
            + "\t\t\tstate.mu.Unlock()\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            + join_same_url_guard
            + "\t\t\tif task.priority {\n"
            "\t\t\t\tm.joinRunningTest(task, state)\n"
            "\t\t\t} else {\n"
            "\t\t\t\tgo m.joinRunningTest(task, state) // the worker is not held for the running test\n"
            "\t\t\t}\n"
            "\t\t\treturn\n"
            "\t\t}\n"
        )
        monitoring_text = replace_once(
            monitoring_text,
            old_execute_task,
            "\tvar state *outboundState\n"
            "\tfor {\n"
            "\t\tm.resetAccess.RLock()\n"
            "\t\tstate = m.reg().outbounds[task.outboundTag]\n"
            "\t\tif state == nil {\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\tm.abandon(task, errNotRegistered) //H: a reload removed it while it was queued; see abandon\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tcanTest := canURLTest(state.outbound)\n"
            "\t\tstate.mu.Lock()\n"
            "\t\tif !canTest || task.resetSeq != state.resetSeq || (task.expected != nil && state.outbound != task.expected) {\n"
            "\t\t\tif task.resetSeq == state.resetSeq && (task.expected == nil || state.outbound == task.expected) {\n"
            "\t\t\t\tif task.priority {\n"
            "\t\t\t\t\tstate.priorityQueued = false\n"
            "\t\t\t\t} else {\n"
            "\t\t\t\t\tstate.queued = false\n"
            "\t\t\t\t\tstate.enqueuedCycle = 0\n"
            "\t\t\t\t}\n"
            "\t\t\t}\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\tm.abandon(task, errNotRegistered)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tprev := state.prevState\n"
            "\t\tif prev != nil {\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\tprev.mu.Lock()\n"
            "\t\t\tvar prevDone chan struct{}\n"
            "\t\t\tvar sameSeq bool\n"
            + prev_same_url_decl
            + "\t\t\tif prev.testing {\n"
            "\t\t\t\tprevDone = prev.testDone\n"
            "\t\t\t\tsameSeq = prev.testResetSeq == task.resetSeq\n"
            + prev_same_url_read
            + "\t\t\t}\n"
            "\t\t\tprev.mu.Unlock()\n"
            "\t\t\tif prevDone == nil {\n"
            "\t\t\t\tstate.mu.Lock()\n"
            "\t\t\t\tif state.prevState == prev {\n"
            "\t\t\t\t\tstate.prevState = nil\n"
            "\t\t\t\t}\n"
            "\t\t\t\tstate.mu.Unlock()\n"
            "\t\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\t\tcontinue\n"
            "\t\t\t}\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\tif sameSeq {\n"
            + prev_same_url_guard
            + "\t\t\t\tif task.priority {\n"
            "\t\t\t\t\tm.joinRunningTest(task, prev)\n"
            "\t\t\t\t} else {\n"
            "\t\t\t\t\tgo m.joinRunningTest(task, prev)\n"
            "\t\t\t\t}\n"
            "\t\t\t\treturn\n"
            "\t\t\t}\n"
            "\t\t\tselect {\n"
            "\t\t\tcase <-m.ctx.Done():\n"
            "\t\t\t\treturn\n"
            "\t\t\tcase <-prevDone:\n"
            "\t\t\t}\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tif !state.testing {\n"
            "\t\t\tstate.testing = true\n"
            "\t\t\tstate.testResetSeq = task.resetSeq\n"
            "\t\t\tstate.testDone = make(chan struct{}) //H\n"
            + start_test_url
            + "\t\t\tstate.mu.Unlock()\n"
            "\t\t\tm.resetAccess.RUnlock()\n"
            "\t\t\tbreak\n"
            "\t\t}\n"
            + join_state_block
            + "\t\tdone := state.testDone\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\tselect {\n"
            "\t\tcase <-m.ctx.Done():\n"
            "\t\t\treturn\n"
            "\t\tcase <-done:\n"
            "\t\t}\n"
            "\t}\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "\t\t\tstate.mu.Lock()\n\t\t\ttask.waits++ //H\n\t\t\ttask.cycleID++\n\t\t\tstate.priorityQueued = false // H: the retry queues it again; left set, every URL test of it was dropped\n\t\t\tstate.mu.Unlock()\n",
            "\t\t\tcurrent := m.getState(task.outboundTag)\n\t\t\tif current == nil || current.outbound != state.outbound || !canURLTest(current.outbound) {\n\t\t\t\tm.abandon(task, errNotRegistered)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tif current != state {\n\t\t\t\tstate.mu.Lock()\n\t\t\t\tif task.resetSeq == state.resetSeq {\n\t\t\t\t\tstate.priorityQueued = false\n\t\t\t\t}\n\t\t\t\tstate.mu.Unlock()\n\t\t\t}\n\t\t\tcurrent.mu.Lock()\n\t\t\tif task.resetSeq != current.resetSeq {\n\t\t\t\tcurrent.mu.Unlock()\n\t\t\t\tm.abandon(task, errNotRegistered)\n\t\t\t\treturn\n\t\t\t}\n\t\t\ttask.waits++ //H\n\t\t\ttask.cycleID++\n\t\t\tcurrent.priorityQueued = false // H: the retry queues it again; left set, every URL test of it was dropped\n\t\t\tcurrent.mu.Unlock()\n",
            outbound_monitoring_go,
        )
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
        if "outbounds := m.reg().outbounds //H\n" in monitoring_text:
            old_save_history_body = (
                "\toutbounds := m.reg().outbounds //H\n"
                "\thistory := &History{\n"
                "\t\tOutboundData: make(map[string]*adapter.URLTestHistory, len(outbounds)), //H\n"
                "\t}\n"
                "\tfor tag, state := range outbounds { //H\n"
            )
        else:
            old_save_history_body = (
                "\thistory := &History{\n"
                "\t\tOutboundData: make(map[string]*adapter.URLTestHistory),\n"
                "\t}\n"
                "\tfor tag, state := range m.reg().outbounds {\n"
            )
        monitoring_text = replace_once(
            monitoring_text,
            "func (m *OutboundMonitoring) saveHistory() error {\n"
            "\tif m.cache == nil {\n"
            "\t\treturn nil\n"
            "\t}\n"
            + old_save_history_body
            + "\t\tstate.mu.Lock()\n"
            "\t\th := state.history\n"
            "\t\tstate.mu.Unlock()\n"
            "\t\thistory.OutboundData[tag] = &h\n"
            "\t}\n"
            "\thistory.OutboundData = savedResults(history.OutboundData) //H: of an encrypted profile, without its servers\n"
            "\tm.remembered.putInto(history.OutboundData)                //H\n"
            "\tcontent, err := json.Marshal(history)\n"
            "\tif err != nil {\n"
            '\t\tm.logger.Error("failed to marshal outbound monitoring history: ", err)\n'
            "\t\treturn err\n"
            "\t}\n"
            '\tm.cache.SaveBinary("outbound_monitoring_history", &adapter.SavedBinary{\n'
            "\t\tLastUpdated: time.Now(),\n"
            "\t\tContent:     content,\n"
            "\t})\n"
            "\treturn nil\n"
            "}",
            "func (m *OutboundMonitoring) saveHistory() error {\n"
            "\tif m.cache == nil {\n"
            "\t\treturn nil\n"
            "\t}\n"
            "\tm.saveAccess.Lock()\n"
            "\tdefer m.saveAccess.Unlock()\n"
            "\tfor {\n"
            "\t\tgen := m.resetGen.Load()\n"
            "\t\tm.cacheDirty.Store(false)\n"
            "\t\tm.resetAccess.RLock()\n"
            "\t\toutbounds := m.reg().outbounds\n"
            "\t\thistory := &History{\n"
            "\t\t\tOutboundData: make(map[string]*adapter.URLTestHistory, len(outbounds)),\n"
            "\t\t}\n"
            "\t\tfor tag, state := range outbounds {\n"
            "\t\t\tif !canURLTest(state.outbound) {\n"
            "\t\t\t\tcontinue\n"
            "\t\t\t}\n"
            "\t\t\tstate.mu.Lock()\n"
            "\t\t\th := state.history\n"
            "\t\t\tstate.mu.Unlock()\n"
            "\t\t\thistory.OutboundData[tag] = &h\n"
            "\t\t}\n"
            "\t\tm.resetAccess.RUnlock()\n"
            "\t\thistory.OutboundData = savedResults(history.OutboundData) //H: of an encrypted profile, without its servers\n"
            "\t\tm.remembered.putInto(history.OutboundData)                //H\n"
            "\t\tcontent, err := json.Marshal(history)\n"
            "\t\tif err != nil {\n"
            '\t\t\tm.logger.Error("failed to marshal outbound monitoring history: ", err)\n'
            "\t\t\treturn err\n"
            "\t\t}\n"
            '\t\tm.cache.SaveBinary("outbound_monitoring_history", &adapter.SavedBinary{\n'
            "\t\t\tLastUpdated: time.Now(),\n"
            "\t\t\tContent:     content,\n"
            "\t\t})\n"
            "\t\tif m.resetGen.Load() == gen {\n"
            "\t\t\treturn nil\n"
            "\t\t}\n"
            "\t}\n"
            "}",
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
            "\t\tif his := takeSaved(history.OutboundData, tag); his != nil { //H\n"
            "\t\t\tif _, ok := m.reg().groups[tag]; ok {\n",
            "\t\tif his := takeSaved(history.OutboundData, tag); his != nil { //H\n"
            "\t\t\tif _, ok := m.reg().groups[tag]; ok || !canURLTest(state.outbound) {\n",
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
        monitoring_text = replace_once(
            monitoring_text,
            "\tout.mu.Lock() //H: results of other tests of this outbound are stored meanwhile\n\tknown := out.history\n\tout.mu.Unlock()\n",
            "\tcurrent := m.getState(tag)\n\tif current == nil || current.outbound != out.outbound || !canURLTest(current.outbound) {\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tcurrent.mu.Lock()\n\tif current.resetSeq != seq {\n\t\tcurrent.mu.Unlock()\n\t\treturn adapter.URLTestHistory{Delay: TimeoutDelay}, errNotRegistered\n\t}\n\tknown := current.history\n\tcurrent.mu.Unlock()\n",
            outbound_monitoring_go,
        )
        monitoring_text = replace_once(
            monitoring_text,
            "m.learnIpInfo(tag, out, known.IpInfo == nil || known.IpInfoFromCache, release) //H",
            "m.learnIpInfoAt(tag, out, seq, known.IpInfo == nil || known.IpInfoFromCache, release) //H",
            outbound_monitoring_go,
        )
        new_collect_anchor = "\t\tif _, ok := registry.groups[tag]; ok { //H\n\t\t\tcontinue\n\t\t}\n"
        monitoring_text = replace_once(
            monitoring_text,
            new_collect_anchor,
            new_collect_anchor + "\t\tif !canURLTest(state.outbound) {\n\t\t\tcontinue\n\t\t}\n",
            outbound_monitoring_go,
        )
        reset_failure_fields = ""
        reset_dial_failures = ""
        reset_ip_lookup = ""
        clear_removed_failures = ""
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
            "\tstate.wayRetests = 0\n"
            + reset_failure_fields
            + "\tstate.mu.Unlock()\n"
            "\tstate.dropWaiting()\n"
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
if not ffi_json.is_file():
    raise RuntimeError(f"Expected file not found: {ffi_json}")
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
