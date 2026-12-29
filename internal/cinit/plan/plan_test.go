// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
)

const meta = "instance-id: iid-test-01\nlocal-hostname: meta-host\n"

func parseNoCloud(t *testing.T, userData, network string) *Plan {
	t.Helper()
	p := Parse(Input{Kind: KindNoCloud, MetaData: []byte(meta), UserData: []byte(userData), NetworkConfig: []byte(network)})
	if err := p.Validate(); err != nil {
		t.Fatalf("plan invalide : %v", err)
	}
	return p
}

// has dit si un événement de ce nom porte toutes les paires données.
func has(p *Plan, name string, kv ...string) bool {
	for _, e := range p.Events {
		if e.Name != name {
			continue
		}
		ok := true
		for i := 0; i+1 < len(kv); i += 2 {
			found := false
			for j := 0; j+1 < len(e.KV); j += 2 {
				if e.KV[j] == kv[i] && e.KV[j+1] == kv[i+1] {
					found = true
				}
			}
			ok = ok && found
		}
		if ok {
			return true
		}
	}
	return false
}

func TestMetaData(t *testing.T) {
	p := parseNoCloud(t, "", "")
	if p.InstanceID != "iid-test-01" || p.Hostname != "meta-host" {
		t.Fatalf("plan = %+v", p)
	}
	if !has(p, "userdata.absent") || !has(p, "hostname.accepted", "source", "meta-data") {
		t.Fatalf("événements = %+v", p.Events)
	}
	for _, bad := range []string{"", "local-hostname: x\n", "instance-id: \"a b\"\n", "- liste\n", "instance-id: [1]\n", "a: &x 1\nb: *x\n"} {
		p := Parse(Input{Kind: KindNoCloud, MetaData: []byte(bad), UserData: []byte("#cloud-config\nhostname: h\n")})
		if p.InstanceID != "" || p.Hostname != "" || !has(p, "datasource.refused") {
			t.Errorf("meta-data %q acceptée : %+v", bad, p)
		}
	}
	p = Parse(Input{Kind: KindNoCloud, MetaData: []byte("instance-id: i-1\npublic-keys: [ssh-ed25519 AAAA]\nautre: 1\n")})
	if !has(p, "metadata.key.refused", "key", "public-keys", "reason", "no_ssh") || !has(p, "metadata.key.ignored", "key", "autre") {
		t.Fatalf("événements = %+v", p.Events)
	}
	if p := Parse(Input{Kind: "autre"}); p.InstanceID != "" || !has(p, "datasource.refused", "reason", "kind_unknown") {
		t.Fatalf("sorte inconnue : %+v", p)
	}
}

func TestConfigDriveMeta(t *testing.T) {
	md := `{"uuid":"0b0c7a2e-8f2b-4c1e-9a53-2c4c0c1d2e3f","hostname":"VM1.Example.NET","admin_pass":"s3cret","public_keys":{"k":"ssh-ed25519 AAAA"},"name":"vm1","random_seed":"AAAA"}`
	p := Parse(Input{Kind: KindConfigDrive, MetaData: []byte(md)})
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Nom avec domaine : refusé, jamais tronqué (nom d'hôte court, 31 caractères au plus).
	if p.InstanceID != "0b0c7a2e-8f2b-4c1e-9a53-2c4c0c1d2e3f" || p.Hostname != "" ||
		!has(p, "hostname.refused", "source", "meta-data", "reason", "fqdn") {
		t.Fatalf("plan = %+v", p)
	}
	for _, k := range []string{"admin_pass", "public_keys", "random_seed"} {
		if !has(p, "metadata.key.refused", "key", k) {
			t.Errorf("%s non refusée", k)
		}
	}
	if !has(p, "metadata.key.ignored", "key", "name") {
		t.Error("clé name non journalisée")
	}
	noSecret(t, p, "s3cret", "AAAA")
	if p := Parse(Input{Kind: KindConfigDrive, MetaData: []byte(`{"uuid":`)}); p.InstanceID != "" {
		t.Fatal("JSON tronqué accepté")
	}
}

// noSecret vérifie qu'aucun événement ne reprend l'une des chaînes données.
func noSecret(t *testing.T, p *Plan, secrets ...string) {
	t.Helper()
	b, _ := json.Marshal(p.Events)
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Errorf("le journal reprend %q : %s", s, b)
		}
	}
}

func TestUserDataFormats(t *testing.T) {
	cases := map[string]string{
		"#!/bin/sh\necho x\n":                             "script_unsupported",
		"#include\nhttps://example.net/x\n":               "include_unsupported",
		"Content-Type: multipart/mixed\n\n":               "mime_unsupported",
		"\x1f\x8b\x08\x00":                                "compressed_unsupported",
		"#cloud-boothook\n":                               "format_unsupported",
		"hostname: x\n":                                   "not_cloud_config",
		"#cloud-config\nhostname: [x\n":                   "yaml_syntax",
		"#cloud-config\n- a\n- b\n":                       "not_a_mapping",
		"#cloud-config\na: 1\n---\nb: 2\n":                "yaml_multiple_documents",
		"#cloud-config\na: &x {b: 1}\nc: *x\n":            "yaml_anchor_refused",
		"#cloud-config\na: {b: 1}\n<<: {c: 2}\n":          "yaml_key_refused",
		"#cloud-config\nhostname: a\nhostname: b\n":       "yaml_duplicate_key",
		"#cloud-config\na: !!python/object:os.system x\n": "yaml_tag_refused",
		"#cloud-config\n? [a, b]\n: c\n":                  "yaml_key_not_scalar",
		"#cloud-config\n" + strings.Repeat("a: [", 40) + strings.Repeat("]", 40) + "\n": "yaml_too_deep",
	}
	for ud, want := range cases {
		p := parseNoCloud(t, ud, "")
		if !has(p, "userdata.refused", "reason", want) {
			t.Errorf("%q : attendu %s, événements %+v", ud, want, p.Events)
		}
		// user-data refusé : le nom d'hôte de meta-data reste applicable.
		if p.Hostname != "meta-host" {
			t.Errorf("%q : nom d'hôte %q", ud, p.Hostname)
		}
	}
	if p := parseNoCloud(t, "#cloud-config  \r\n", ""); has(p, "userdata.refused") {
		t.Error("#cloud-config seul refusé")
	}
	big := "#cloud-config\n# " + strings.Repeat("x", MaxUserData)
	if p := parseNoCloud(t, big, ""); !has(p, "userdata.refused", "reason", "too_large") {
		t.Error("user-data trop grand accepté")
	}
}

func TestCloudConfigKeys(t *testing.T) {
	ud := `#cloud-config
hostname: FW-Par1-A
fqdn: fw-par1-a.example.net
password: hunter2-secret
chpasswd:
  expire: false
  users:
    - {name: root, password: hunter2-secret}
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsecretkeymaterial test
ssh_pwauth: true
users:
  - name: admin
    passwd: $6$rounds=4096$hunter2-secret
random_seed: {data: hunter2-secret}
packages: [doas]
timezone: Europe/Paris
"cle bizarre hunter2-secret": 1
inconnue: {a: hunter2-secret}
`
	p := parseNoCloud(t, ud, "")
	// fqdn avec domaine refusé : le nom court de hostname est retenu.
	if p.Hostname != "fw-par1-a" || !has(p, "key.refused", "key", "fqdn", "reason", "fqdn") {
		t.Fatalf("nom d'hôte = %q, événements %+v", p.Hostname, p.Events)
	}
	for k, reason := range map[string]string{
		"password": "credential", "chpasswd": "credential", "ssh_authorized_keys": "credential",
		"random_seed": "credential", "ssh_pwauth": "no_ssh", "users": "account",
	} {
		if !has(p, "key.refused", "key", k, "reason", reason) {
			t.Errorf("%s : refus %s absent", k, reason)
		}
	}
	if !has(p, "key.ignored", "key", "packages", "reason", "unsupported") ||
		!has(p, "key.ignored", "key", "timezone", "reason", "unsupported") ||
		!has(p, "key.ignored", "key", "inconnue", "reason", "unknown") ||
		!has(p, "key.ignored", "key", "(invalide)", "reason", "unknown") {
		t.Errorf("clés ignorées mal journalisées : %+v", p.Events)
	}
	noSecret(t, p, "hunter2", "AAAAC3", "secretkeymaterial")

	p = parseNoCloud(t, "#cloud-config\nhostname: -bad-\n", "")
	if p.Hostname != "meta-host" || !has(p, "key.refused", "key", "hostname", "reason", "invalid") {
		t.Errorf("nom d'hôte invalide : %+v", p)
	}
	p = parseNoCloud(t, "#cloud-config\nhostname: court\n", "")
	if p.Hostname != "court" {
		t.Errorf("nom d'hôte = %q", p.Hostname)
	}
}

func TestHostnameShort(t *testing.T) {
	max := strings.Repeat("a", MaxHostnameLen)
	for in, want := range map[string][2]string{
		"FW-1":                  {"fw-1", ""},
		"fw-1.":                 {"fw-1", ""},
		max:                     {max, ""},
		max + "b":               {"", HostnameTooLong},
		"fw.example.net":        {"", HostnameFQDN},
		"fw..example":           {"", HostnameInvalid},
		"-fw":                   {"", HostnameInvalid},
		"fw_1":                  {"", HostnameInvalid},
		"":                      {"", HostnameInvalid},
		strings.Repeat("a", 64): {"", HostnameInvalid},
	} {
		if h, why := CheckHostname(in); h != want[0] || why != want[1] {
			t.Errorf("CheckHostname(%q) = %q, %q ; attendu %q, %q", in, h, why, want[0], want[1])
		}
	}
	// Trop long dans user-data : refusé, local-hostname de meta-data retenu.
	p := parseNoCloud(t, "#cloud-config\nhostname: "+max+"b\n", "")
	if p.Hostname != "meta-host" || !has(p, "key.refused", "key", "hostname", "reason", "too_long") {
		t.Errorf("nom trop long : %+v", p)
	}
	// local-hostname complet dans meta-data : refusé.
	p = Parse(Input{Kind: KindNoCloud, MetaData: []byte("instance-id: i-1\nlocal-hostname: vm1.example.net\n")})
	if p.Hostname != "" || !has(p, "hostname.refused", "source", "meta-data", "reason", "fqdn") {
		t.Errorf("local-hostname complet : %+v", p)
	}
	// Un plan reçu avec un nom long ou complet est refusé par Validate.
	for _, h := range []string{max + "b", "fw.example.net"} {
		if err := (&Plan{InstanceID: "i", Hostname: h}).Validate(); err == nil {
			t.Errorf("Validate accepte %q", h)
		}
	}
}

func TestWriteFiles(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("binaire\x00\x01"))
	ud := `#cloud-config
write_files:
  - path: /usr/local/etc/exemple.conf
    content: |
      clé = valeur-sensible
    permissions: '0600'
    owner: root:wheel
  - path: /var/db/exemple.bin
    encoding: b64
    content: ` + b64 + `
    permissions: 0640
    owner: cloisonapi
    append: true
  - path: /tmp/binaire
    content: !!binary |
      ` + b64 + `
  - path: relatif/chemin
    content: x
  - path: /etc/../etc/passwd
    content: x
  - path: /tmp/setuid
    permissions: '4755'
  - path: /tmp/gz
    encoding: gzip
    content: x
  - path: /tmp/differe
    defer: true
  - path: /tmp/inconnue
    autre: 1
  - content: sans chemin
  - path: /tmp/vide
`
	p := parseNoCloud(t, ud, "")
	want := []WriteFile{
		{Path: "/usr/local/etc/exemple.conf", Content: []byte("clé = valeur-sensible\n"), Mode: 0o600, Owner: "root", Group: "wheel"},
		{Path: "/var/db/exemple.bin", Content: []byte("binaire\x00\x01"), Mode: 0o640, Owner: "cloisonapi", Group: "wheel", Append: true},
		{Path: "/tmp/binaire", Content: []byte("binaire\x00\x01"), Mode: 0o644, Owner: "root", Group: "wheel"},
		{Path: "/tmp/vide", Content: []byte{}, Mode: 0o644, Owner: "root", Group: "wheel"},
	}
	if !reflect.DeepEqual(p.WriteFiles, want) {
		t.Fatalf("write_files = %+v", p.WriteFiles)
	}
	for idx, reason := range map[string]string{
		"3": "path_invalid", "4": "path_invalid", "5": "permissions_invalid", "6": "encoding_unsupported",
		"7": "defer_unsupported", "8": "unknown_key", "9": "path_missing",
	} {
		if !has(p, "write_file.refused", "index", idx, "reason", reason) {
			t.Errorf("entrée %s : refus %s absent", idx, reason)
		}
	}
	noSecret(t, p, "valeur-sensible")
	if p := parseNoCloud(t, "#cloud-config\nwrite_files: {path: /x}\n", ""); !has(p, "key.refused", "key", "write_files") {
		t.Error("write_files non liste accepté")
	}
}

func TestCommands(t *testing.T) {
	ud := `#cloud-config
bootcmd:
  - echo secret-token-123 > /dev/null
  - [sysrc, -f, /boot/loader.conf, "boot_multicons=YES"]
runcmd:
  - service cloison_apid restart
`
	p := parseNoCloud(t, ud, "")
	if len(p.BootCmd) != 2 || p.BootCmd[0].Shell == "" || len(p.BootCmd[1].Argv) != 4 || len(p.RunCmd) != 1 {
		t.Fatalf("commandes = %+v %+v", p.BootCmd, p.RunCmd)
	}
	noSecret(t, p, "secret-token-123")
	for _, bad := range []string{"runcmd: texte\n", "runcmd:\n  - {a: 1}\n", "runcmd:\n  - []\n", "runcmd:\n  - ['']\n", "runcmd:\n  - [a, [b]]\n", "runcmd:\n  - ~\n"} {
		p := parseNoCloud(t, "#cloud-config\n"+bad, "")
		if len(p.RunCmd) != 0 || !has(p, "key.refused", "key", "runcmd") {
			t.Errorf("%q accepté : %+v", bad, p.RunCmd)
		}
	}
}

func TestCloison(t *testing.T) {
	ud := `#cloud-config
cloison:
  enclaves:
    - name: edge
      interfaces:
        - byOrder: 0
      tunnels:
        - name: ipsec-lyon
          profile: fortinet-fortigate-route@7.4
    - name: mgmt
      interfaces:
        - byMAC: 52:54:00:AB:cd:01
        - byName: vtnet2
    - name: agences
      interfaces:
        - byAddress: 172.16.0.0/12
    - name: system
`
	p := parseNoCloud(t, ud, "")
	if p.Cloison == nil || p.CloisonRefused != "" {
		t.Fatalf("déclaration refusée : %s %+v", p.CloisonRefused, p.Events)
	}
	reqs := p.Cloison.Requests()
	if len(p.Cloison.Enclaves) != 4 || len(reqs) != 4 || p.Cloison.TunnelCount() != 1 {
		t.Fatalf("déclaration = %+v", p.Cloison)
	}
	if reqs[0].Enclave != "edge" || reqs[0].Selector.String() != "byOrder:0" ||
		reqs[1].Selector.String() != "byMAC:52:54:00:ab:cd:01" || reqs[2].Selector.String() != "byName:vtnet2" ||
		reqs[3].Selector.String() != "byAddress:172.16.0.0/12" {
		t.Fatalf("demandes = %+v", reqs)
	}
	if !has(p, "cloison.validated", "enclaves", "4", "interfaces", "4", "tunnels", "1") {
		t.Fatalf("événements = %+v", p.Events)
	}
	for _, empty := range []string{"cloison:\n", "cloison: {}\n", "cloison:\n  enclaves:\n", "cloison:\n  enclaves: []\n"} {
		if p := parseNoCloud(t, "#cloud-config\n"+empty, ""); p.Cloison == nil || len(p.Cloison.Enclaves) != 0 {
			t.Fatalf("déclaration vide %q : %+v", empty, p)
		}
	}

	refused := map[string]string{
		"cloison: texte\n":              "not_a_mapping",
		"cloison:\n  perimeters: {}\n":  "unknown_key",
		"cloison:\n  enclaves: texte\n": "enclaves_not_a_list",
		// Forme indexée par le nom : retirée, une seule forme (liste d'objets avec name).
		"cloison:\n  enclaves:\n    edge:\n      interfaces: [{byOrder: 0}]\n":                                       "enclaves_not_a_list",
		"cloison:\n  enclaves:\n    - edge\n":                                                                        "enclave_invalid",
		"cloison:\n  enclaves:\n    - ~\n":                                                                           "enclave_invalid",
		"cloison:\n  enclaves:\n    - {name: Edge}\n":                                                                "enclave_name_invalid",
		"cloison:\n  enclaves:\n    - {name: default}\n":                                                             "enclave_name_invalid",
		"cloison:\n  enclaves:\n    - {name: [a]}\n":                                                                 "enclave_name_invalid",
		"cloison:\n  enclaves:\n    - {name: a}\n    - {name: a}\n":                                                  "enclave_duplicate",
		"cloison:\n  enclaves:\n    - {interfaces: []}\n":                                                            "enclave_name_invalid",
		"cloison:\n  enclaves:\n    - {name: system, interfaces: [{byOrder: 0}]}\n":                                  "system_has_no_network",
		"cloison:\n  enclaves:\n    - {name: edge, psk: hunter2}\n":                                                  "secret_refused",
		"cloison:\n  enclaves:\n    - {name: edge, autre: 1}\n":                                                      "unknown_key",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: {byOrder: 0}}\n":                                      "interfaces_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: -1}]}\n":                                   "selector_order_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 256}]}\n":                                  "selector_order_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 0, byName: vtnet0}]}\n":                    "selector_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{block_bogon_networks: true}]}\n":                    "selector_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 0, block_bogon_networks: 1}]}\n":           "block_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 0, block_bogon_networks: 'true'}]}\n":      "block_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 0, block_bogon_networks: null}]}\n":        "block_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byOrder: 0, block_lan: true}]}\n":                   "selector_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byName: 'vtnet0; reboot'}]}\n":                      "selector_name_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byMAC: '52:54:00'}]}\n":                             "selector_mac_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byAddress: 10.0.0.1/8}]}\n":                         "selector_address_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, interfaces: [{byDriver: vtnet}]}\n":                               "selector_kind_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: t1}]}\n":                                         "tunnel_profile_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: 'T 1', profile: p@1}]}\n":                        "tunnel_name_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: t1, profile: p@1, psk: hunter2}]}\n":             "secret_refused",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: t1, profile: p@1}, {name: t1, profile: p@1}]}\n": "tunnel_duplicate",

		// Règles de nom de l'API (A32.3) : lettre en tête, 31 caractères au plus, mots réservés.
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: 1lyon, profile: p@1}]}\n":                            "tunnel_name_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: tttttttttttttttttttttttttttttttt, profile: p@1}]}\n": "tunnel_name_invalid",
		"cloison:\n  enclaves:\n    - {name: edge, tunnels: [{name: automatic, profile: p@1}]}\n":                        "tunnel_name_invalid",
		"cloison:\n  enclaves:\n    - {name: tunnels}\n":                                                                 "enclave_name_invalid",
		"cloison:\n  enclaves:\n    - {name: status}\n":                                                                  "enclave_name_invalid",
	}
	for decl, want := range refused {
		p := parseNoCloud(t, "#cloud-config\n"+decl, "")
		if p.Cloison != nil || p.CloisonRefused != want || !has(p, "cloison.refused", "reason", want) {
			t.Errorf("%q : refus %q, attendu %q", decl, p.CloisonRefused, want)
		}
		noSecret(t, p, "hunter2")
	}
}

func TestNetworkV2(t *testing.T) {
	nc := `network:
  version: 2
  renderer: networkd
  ethernets:
    vtnet0:
      dhcp4: yes
      dhcp6: true
      mtu: 1400
    admin:
      match:
        macaddress: "52:54:00:AB:CD:02"
        name: vtnet1
      set-name: eth1
      addresses:
        - 10.0.3.20/24
        - "FD00:0:0:3::20/64"
      gateway4: 10.0.3.2
      gateway6: fd00:0:0:3::1
      nameservers:
        addresses: [192.0.2.53]
        search: [example.net]
      routes:
        - to: 10.9.0.0/16
          via: 10.0.3.254
          metric: 100
        - to: default
          via: 10.0.3.2
`
	p := parseNoCloud(t, "", nc)
	if p.Network == nil || p.NetworkRefused != "" {
		t.Fatalf("réseau refusé : %s %+v", p.NetworkRefused, p.Events)
	}
	want := []NetInterface{
		{ID: "vtnet0", Name: "vtnet0", DHCP4: true, MTU: 1400},
		{ID: "admin", MAC: "52:54:00:ab:cd:02", Addresses: []string{"10.0.3.20/24", "fd00:0:0:3::20/64"},
			Gateway4: "10.0.3.2", Gateway6: "fd00:0:0:3::1", Routes: []Route{{To: "10.9.0.0/16", Via: "10.0.3.254"}}},
	}
	if !reflect.DeepEqual(p.Network.Interfaces, want) {
		t.Fatalf("interfaces = %+v", p.Network.Interfaces)
	}
	if !has(p, "network.dns.ignored", "interface", "admin", "reason", "dns_over_tls_only") ||
		!has(p, "network.key.ignored", "interface", "vtnet0", "key", "dhcp6") ||
		!has(p, "network.key.ignored", "interface", "admin", "key", "set-name") ||
		!has(p, "network.key.ignored", "key", "renderer") {
		t.Fatalf("événements = %+v", p.Events)
	}
	noSecret(t, p, "192.0.2.53")

	refused := map[string]string{
		"version: 3\n":                                                                                     "version_unsupported",
		"ethernets: {}\n":                                                                                  "version_unsupported",
		"version: 2\nethernets: [a]\n":                                                                     "not_a_mapping",
		"version: 2\nbonds: {bond0: {}}\n":                                                                 "device_type_unsupported",
		"version: 2\nethernets:\n  eth0.1: {dhcp4: true}\n":                                                "interface_name_invalid",
		"version: 2\nethernets:\n  a: {match: {name: 'en*'}}\n":                                            "match_name_invalid",
		"version: 2\nethernets:\n  a: {match: {driver: virtio}}\n":                                         "match_key_unsupported",
		"version: 2\nethernets:\n  vtnet0: {dhcp4: peut-être}\n":                                           "dhcp4_invalid",
		"version: 2\nethernets:\n  vtnet0: {addresses: [10.0.0.1]}\n":                                      "netmask_invalid",
		"version: 2\nethernets:\n  vtnet0: {addresses: [0.0.0.0/8]}\n":                                     "address_invalid",
		"version: 2\nethernets:\n  vtnet0: {addresses: [224.0.0.1/4]}\n":                                   "address_invalid",
		"version: 2\nethernets:\n  vtnet0: {gateway4: 'fe80::1'}\n":                                        "gateway_invalid",
		"version: 2\nethernets:\n  vtnet0: {mtu: 100}\n":                                                   "mtu_invalid",
		"version: 2\nethernets:\n  vtnet0: {routes: [{to: 10.0.0.0/8, via: 'fd00::1'}]}\n":                 "route_family_mismatch",
		"version: 2\nethernets:\n  vtnet0: {routes: [{to: 10.0.0.1/8, via: 10.1.1.1}]}\n":                  "route_to_invalid",
		"version: 2\nethernets:\n  vtnet0: {gateway4: 10.0.0.1, routes: [{to: default, via: 10.0.0.2}]}\n": "gateway_conflict",
		"version: 2\nethernets:\n  vtnet0: {dhcp4: true}\nconfig: []\n":                                    "v2_with_config",
		"version: 2\nethernets:\n  a: {match: {name: vtnet0}}\n  b: {match: {name: vtnet0}}\n":             "invalid",
		"version: [2\n": "yaml_syntax",
	}
	for nc, want := range refused {
		p := parseNoCloud(t, "", nc)
		if p.Network != nil || p.NetworkRefused != want {
			t.Errorf("%q : refus %q, attendu %q", nc, p.NetworkRefused, want)
		}
	}
	p = parseNoCloud(t, "", "network:\n  config: disabled\n")
	if p.Network == nil || !p.Network.Disabled {
		t.Fatalf("config: disabled : %+v", p)
	}
}

func TestNetworkV1(t *testing.T) {
	nc := `version: 1
config:
  - type: physical
    name: vtnet0
    subnets:
      - type: dhcp
  - type: physical
    name: eth1
    mac_address: "52:54:00:ab:cd:02"
    mtu: 1500
    subnets:
      - type: static
        address: 10.0.3.20
        netmask: 255.255.255.0
        gateway: 10.0.3.2
        dns_nameservers: [192.0.2.53]
        routes:
          - network: 10.9.0.0
            netmask: 255.255.0.0
            gateway: 10.0.3.254
      - type: static6
        address: fd00:0:0:3::20/64
      - type: ipv6_slaac
  - type: nameserver
    address: [192.0.2.53]
  - type: route
    destination: 10.10.0.0/16
    gateway: 10.0.3.253
`
	p := parseNoCloud(t, "", nc)
	if p.Network == nil {
		t.Fatalf("réseau refusé : %s", p.NetworkRefused)
	}
	want := []NetInterface{
		{ID: "vtnet0", Name: "vtnet0", DHCP4: true},
		{ID: "eth1", MAC: "52:54:00:ab:cd:02", MTU: 1500, Addresses: []string{"10.0.3.20/24", "fd00:0:0:3::20/64"},
			Gateway4: "10.0.3.2", Routes: []Route{{To: "10.9.0.0/16", Via: "10.0.3.254"}}},
	}
	if !reflect.DeepEqual(p.Network.Interfaces, want) {
		t.Fatalf("interfaces = %+v", p.Network.Interfaces)
	}
	if !reflect.DeepEqual(p.Network.Routes, []Route{{To: "10.10.0.0/16", Via: "10.0.3.253"}}) {
		t.Fatalf("routes = %+v", p.Network.Routes)
	}
	if !has(p, "network.dns.ignored", "interface", "eth1") || !has(p, "network.dns.ignored", "reason", "dns_over_tls_only") ||
		!has(p, "network.key.ignored", "interface", "eth1", "key", "subnets.type") {
		t.Fatalf("événements = %+v", p.Events)
	}
	refused := map[string]string{
		"version: 1\nconfig: {}\n":                                   "not_a_sequence",
		"version: 1\nconfig:\n  - type: bond\n":                      "device_type_unsupported",
		"version: 1\nconfig:\n  - name: vtnet0\n":                    "device_type_unsupported",
		"version: 1\nconfig:\n  - {type: physical, name: 'eth 0'}\n": "interface_name_invalid",
		"version: 1\nconfig:\n  - {type: physical, name: vtnet0, subnets: [{type: static, address: 10.0.0.1}]}\n":                       "netmask_invalid",
		"version: 1\nconfig:\n  - {type: physical, name: vtnet0, subnets: [{type: static, address: 10.0.0.1, netmask: 255.0.255.0}]}\n": "netmask_invalid",
		"version: 1\nconfig:\n  - {type: physical, name: vtnet0, subnets: [{type: ppp}]}\n":                                             "subnet_type_unsupported",
		"version: 1\nconfig:\n  - {type: route, destination: 0.0.0.0/0, gateway: 10.0.0.1}\n":                                           "default_route_without_interface",
		"version: 1\nconfig: []\nethernets: {}\n":                                                                                       "v1_with_ethernets",
	}
	for nc, want := range refused {
		p := parseNoCloud(t, "", nc)
		if p.Network != nil || p.NetworkRefused != want {
			t.Errorf("%q : refus %q, attendu %q", nc, p.NetworkRefused, want)
		}
	}
}

func TestNetworkData(t *testing.T) {
	nd := `{"links":[
  {"id":"tap0","type":"phy","ethernet_mac_address":"FA:16:3E:00:00:01","mtu":1500},
  {"id":"tap1","type":"ovs","ethernet_mac_address":"fa:16:3e:00:00:02","mtu":null}],
 "networks":[
  {"id":"n0","type":"ipv4_dhcp","link":"tap0"},
  {"id":"n1","type":"ipv4","link":"tap1","ip_address":"10.0.3.20","netmask":"255.255.255.0","gateway":"10.0.3.2",
   "routes":[{"network":"0.0.0.0","netmask":"0.0.0.0","gateway":"10.0.3.2"},{"network":"10.9.0.0","netmask":"255.255.0.0","gateway":"10.0.3.254"}],
   "dns_nameservers":["192.0.2.53"]},
  {"id":"n2","type":"ipv6","link":"tap1","ip_address":"fd00:0:0:3::20","netmask":"ffff:ffff:ffff:ffff::","gateway":"fd00:0:0:3::1"},
  {"id":"n3","type":"ipv6_slaac","link":"tap0"}],
 "services":[{"type":"dns","address":"192.0.2.53"}]}`
	p := Parse(Input{Kind: KindConfigDrive, MetaData: []byte(`{"uuid":"i-1"}`), NetworkData: []byte(nd)})
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Network == nil {
		t.Fatalf("réseau refusé : %s", p.NetworkRefused)
	}
	want := []NetInterface{
		{ID: "tap0", MAC: "fa:16:3e:00:00:01", DHCP4: true, MTU: 1500},
		{ID: "tap1", MAC: "fa:16:3e:00:00:02", Addresses: []string{"10.0.3.20/24", "fd00:0:0:3::20/64"},
			Gateway4: "10.0.3.2", Gateway6: "fd00:0:0:3::1", Routes: []Route{{To: "10.9.0.0/16", Via: "10.0.3.254"}}},
	}
	if !reflect.DeepEqual(p.Network.Interfaces, want) {
		t.Fatalf("interfaces = %+v", p.Network.Interfaces)
	}
	if !has(p, "network.dns.ignored", "interface", "tap1") || !has(p, "network.dns.ignored", "count", "1") {
		t.Fatalf("événements = %+v", p.Events)
	}
	refused := map[string]string{
		`{"links":[{"id":"a","type":"bond","ethernet_mac_address":"fa:16:3e:00:00:01"}]}`:                                                                 "device_type_unsupported",
		`{"links":[{"id":"a","ethernet_mac_address":"zz"}]}`:                                                                                              "match_mac_invalid",
		`{"links":[],"networks":[{"type":"ipv4_dhcp","link":"absent"}]}`:                                                                                  "network_without_link",
		`{"links":[{"id":"a","ethernet_mac_address":"fa:16:3e:00:00:01"}],"networks":[{"type":"ipv4","link":"a","ip_address":"fd00::1","netmask":"64"}]}`: "address_family_mismatch",
		`{"links":`: "json_syntax",
	}
	for nd, want := range refused {
		p := Parse(Input{Kind: KindConfigDrive, MetaData: []byte(`{"uuid":"i-1"}`), NetworkData: []byte(nd)})
		if p.Network != nil || p.NetworkRefused != want {
			t.Errorf("%q : refus %q, attendu %q", nd, p.NetworkRefused, want)
		}
	}
}

func TestValidateRejectsForgedPlan(t *testing.T) {
	forged := []*Plan{
		{InstanceID: "a b"},
		{InstanceID: "i", Hostname: "x; reboot"},
		{InstanceID: "i", Hostname: "MAJ"},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0\"; reboot"}}}},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0", MAC: "52:54:00:00:00:01"}}}},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0", Addresses: []string{"10.0.0.1/24 up"}}}}},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0", Addresses: []string{"010.0.0.1/24"}}}}},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0", Gateway4: "fe80::1%vtnet0"}}}},
		{InstanceID: "i", Network: &Network{Interfaces: []NetInterface{{ID: "a", Name: "vtnet0", MTU: 70000}}}},
		{InstanceID: "i", Network: &Network{Routes: []Route{{To: "0.0.0.0/0", Via: "10.0.0.1"}}}},
		{InstanceID: "i", Network: &Network{Routes: []Route{{To: "10.0.0.0/8", Via: "10.0.0.1 -iface lo0"}}}},
		{InstanceID: "i", WriteFiles: []WriteFile{{Path: "relatif", Owner: "root", Group: "wheel"}}},
		{InstanceID: "i", WriteFiles: []WriteFile{{Path: "/a/../b", Owner: "root", Group: "wheel"}}},
		{InstanceID: "i", WriteFiles: []WriteFile{{Path: "/a", Owner: "root", Group: "wheel", Mode: 0o4755}}},
		{InstanceID: "i", WriteFiles: []WriteFile{{Path: "/a", Owner: "ro ot", Group: "wheel"}}},
		{InstanceID: "i", RunCmd: []Command{{}}},
		{InstanceID: "i", RunCmd: []Command{{Shell: "a", Argv: []string{"b"}}}},
		{InstanceID: "i", BootCmd: []Command{{Shell: "a\x00b"}}},
		{InstanceID: "i", Cloison: &Declaration{Enclaves: []Enclave{{Name: "Edge"}}}},
		{InstanceID: "i", Events: []Event{{Name: "Pas Un Nom"}}},
		{InstanceID: "i", Events: []Event{{Name: "a.b", KV: []string{"seul"}}}},
		{InstanceID: "i", Events: []Event{{Name: "a.b", KV: []string{"clé libre", "v"}}}},
	}
	for i, p := range forged {
		if err := p.Validate(); err == nil {
			t.Errorf("plan forgé %d accepté : %+v", i, p)
		}
	}
}

func TestPlanJSONRoundTrip(t *testing.T) {
	p := parseNoCloud(t, "#cloud-config\nhostname: h\nwrite_files:\n  - path: /tmp/a\n    content: abc\nruncmd:\n  - [a, b]\ncloison:\n  enclaves:\n    - name: edge\n      interfaces: [{byOrder: 0}]\n",
		"version: 2\nethernets:\n  vtnet0: {dhcp4: true}\n")
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Plan
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, &q) {
		t.Fatalf("aller-retour JSON différent :\n%+v\n%+v", p, &q)
	}
}

// Cases d'une interface : analyse, puis aller-retour JSON, forme sans case comprise.
func TestInterfaceBlocks(t *testing.T) {
	p := parseNoCloud(t, "#cloud-config\ncloison:\n  enclaves:\n    - name: edge\n      interfaces:\n"+
		"        - block_public_networks: true\n          byName: vtnet0\n          block_public_networks_extended: yes\n          block_bogon_networks: false\n"+
		"        - byOrder: 1\n", "")
	if p.Cloison == nil {
		t.Fatalf("refusée : %s", p.CloisonRefused)
	}
	b, err := json.Marshal(p.Cloison)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"enclaves":[{"name":"edge","interfaces":[{"block_bogon_networks":false,"block_public_networks":true,"block_public_networks_extended":true,"byName":"vtnet0"},{"byOrder":1}]}]}`
	if string(b) != want {
		t.Errorf("JSON : %s", b)
	}
	var d Declaration
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][]ifsel.Request{p.Cloison.Requests(), d.Requests()} {
		if len(r) != 2 || r[0].Selector.String() != "byName:vtnet0" || r[0].Blocks.Refused() != "PUBLIC PUBLIC_EXT" ||
			r[1].Selector.String() != "byOrder:1" || r[1].Blocks.Refused() != "BOGON" {
			t.Errorf("demandes : %+v", r)
		}
	}
	for _, bad := range []string{`{"byOrder":0,"block_lan":true}`, `{"block_bogon_networks":true}`, `{"byOrder":0,"block_bogon_networks":"x"}`} {
		if err := json.Unmarshal([]byte(bad), &Interface{}); err == nil {
			t.Errorf("%s : admis", bad)
		}
	}
}
