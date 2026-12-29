// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"encoding/json"
	"testing"
)

// checkPlan : invariants d'un plan, quelle que soit l'entrée. L'analyse ne tombe
// jamais, le plan passe le contrôle fait avant application et survit à l'aller-retour
// JSON entre le processus d'analyse et celui qui applique.
func checkPlan(t *testing.T, p *Plan) {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Fatalf("plan invalide : %v\n%+v", err, p)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Plan
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	if err := q.Validate(); err != nil {
		t.Fatalf("plan invalide après l'aller-retour : %v", err)
	}
	if p.Network != nil && p.NetworkRefused != "" || p.Cloison != nil && p.CloisonRefused != "" {
		t.Fatalf("partie à la fois acceptée et refusée : %+v", p)
	}
	if p.InstanceID == "" && (p.Hostname != "" || p.Network != nil || p.Cloison != nil || len(p.WriteFiles)+len(p.BootCmd)+len(p.RunCmd) > 0) {
		t.Fatalf("plan sans instance mais non vide : %+v", p)
	}
}

func FuzzCloudConfig(f *testing.F) {
	seeds := []string{
		"#cloud-config\nhostname: fw\nfqdn: fw.example.net\n",
		"#cloud-config\nwrite_files:\n  - path: /tmp/a\n    content: !!binary |\n      YWJj\n    permissions: '0600'\n    owner: root:wheel\n",
		"#cloud-config\nbootcmd:\n  - echo a\n  - [echo, b]\nruncmd: [c]\n",
		"#cloud-config\ncloison:\n  enclaves:\n    - name: edge\n      interfaces:\n        - byOrder: 0\n      tunnels:\n        - {name: t1, profile: p@1.0}\n    - name: mgmt\n      interfaces: [{byMAC: '52:54:00:00:00:01'}, {byName: vtnet1}, {byAddress: 10.0.0.0/8, block_public_networks: true}]\n",
		"#cloud-config\ncloison:\n  enclaves:\n    edge:\n      interfaces: [{byOrder: 0}]\n",
		"#cloud-config\ncloison:\n  enclaves:\n    - name: agences\n",
		"#cloud-config\nusers: [{name: a, passwd: x}]\nssh_authorized_keys: [k]\npassword: p\n",
		"#cloud-config\na: &x [1]\nb: *x\n<<: {c: 1}\n",
		"#!/bin/sh\n", "", "#cloud-config", "#cloud-config\n---\n---\n",
		"#cloud-config\n? {a: 1}\n: 2\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		checkPlan(t, Parse(Input{Kind: KindNoCloud, MetaData: []byte("instance-id: i-1\n"), UserData: data}))
	})
}

func FuzzNetworkConfig(f *testing.F) {
	seeds := []string{
		"version: 2\nethernets:\n  vtnet0:\n    dhcp4: true\n    mtu: 1400\n",
		"network:\n  version: 2\n  ethernets:\n    a:\n      match: {macaddress: '52:54:00:00:00:01'}\n      addresses: [10.0.3.20/24, 'fd00::20/64']\n      gateway4: 10.0.3.2\n      routes: [{to: default, via: 'fd00::1'}, {to: 10.9.0.0/16, via: 10.0.3.254}]\n      nameservers: {addresses: [192.0.2.53]}\n",
		"version: 1\nconfig:\n  - type: physical\n    name: vtnet0\n    mac_address: '52:54:00:00:00:01'\n    subnets:\n      - {type: static, address: 10.0.0.5, netmask: 255.255.255.0, gateway: 10.0.0.1, routes: [{network: 10.1.0.0, netmask: 255.255.0.0, gateway: 10.0.0.2}]}\n      - {type: dhcp}\n  - {type: nameserver, address: [192.0.2.53]}\n  - {type: route, destination: 10.2.0.0/16, gateway: 10.0.0.3}\n",
		"network: {config: disabled}\n", "version: 2\nbonds: {}\n", "", "version: 9\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		checkPlan(t, Parse(Input{Kind: KindNoCloud, MetaData: []byte("instance-id: i-1\n"), NetworkConfig: data}))
	})
}

func FuzzConfigDrive(f *testing.F) {
	f.Add([]byte(`{"uuid":"i-1","hostname":"h","public_keys":{"a":"b"}}`),
		[]byte(`{"links":[{"id":"a","type":"phy","ethernet_mac_address":"fa:16:3e:00:00:01","mtu":1500}],"networks":[{"type":"ipv4","link":"a","ip_address":"10.0.0.5","netmask":"255.255.255.0","gateway":"10.0.0.1","routes":[{"network":"0.0.0.0","netmask":"0.0.0.0","gateway":"10.0.0.1"}]},{"type":"ipv6","link":"a","ip_address":"fd00::5","netmask":"ffff:ffff:ffff:ffff::"}],"services":[{"type":"dns","address":"192.0.2.53"}]}`))
	f.Add([]byte(`{}`), []byte(`{"links":[],"networks":[{"type":"ipv4_dhcp","link":"x"}]}`))
	f.Fuzz(func(t *testing.T, meta, network []byte) {
		checkPlan(t, Parse(Input{Kind: KindConfigDrive, MetaData: meta, NetworkData: network}))
	})
}

func FuzzMetaData(f *testing.F) {
	f.Add([]byte("instance-id: iid-1\nlocal-hostname: h\n"))
	f.Add([]byte("{instance-id: a, public-keys: [k]}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkPlan(t, Parse(Input{Kind: KindNoCloud, MetaData: data, UserData: []byte("#cloud-config\nhostname: x\n")}))
	})
}
