// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Clés de #cloud-config refusées, avec le motif journalisé :
//   - credential : secret ou moyen d'accès (jamais par cloud-init, ADR-0014) ;
//   - no_ssh : l'image n'a aucun SSH (ADR-0029) ;
//   - account : les comptes se créent sur la console puis par l'API (ADR-0018, B29).
var keyRefused = map[string]string{
	"password": "credential", "chpasswd": "credential", "ssh_authorized_keys": "credential",
	"ssh_keys": "credential", "ssh_import_id": "credential", "random_seed": "credential",
	"ssh_pwauth": "no_ssh", "ssh_genkeytypes": "no_ssh", "ssh_deletekeys": "no_ssh",
	"ssh_publish_hostkeys": "no_ssh", "ssh": "no_ssh", "disable_root": "no_ssh",
	"disable_root_opts": "no_ssh", "allow_public_ssh_keys": "no_ssh",
	"ssh_quiet_keygen": "no_ssh", "no_ssh_fingerprints": "no_ssh",
	"users": "account", "groups": "account", "user": "account",
}

// Clés de cloud-init connues mais hors du sous-ensemble : ignorées, motif « unsupported ».
// Toute autre clé est ignorée avec le motif « unknown ».
var keyUnsupported = map[string]bool{
	"packages": true, "package_update": true, "package_upgrade": true,
	"package_reboot_if_required": true, "network": true, "ntp": true, "timezone": true,
	"locale": true, "mounts": true, "swap": true, "ca_certs": true, "ca-certs": true,
	"resolv_conf": true, "manage_resolv_conf": true, "manage_etc_hosts": true,
	"power_state": true, "phone_home": true, "final_message": true, "growpart": true,
	"resize_rootfs": true, "disk_setup": true, "fs_setup": true, "apt": true,
	"yum_repos": true, "snap": true, "ansible": true, "puppet": true, "chef": true,
	"salt_minion": true, "rsyslog": true, "keyboard": true, "preserve_hostname": true,
	"prefer_fqdn_over_hostname": true, "create_hostname_file": true, "merge_how": true,
	"merge_type": true, "output": true, "cloud_init_modules": true,
	"cloud_config_modules": true, "cloud_final_modules": true, "system_info": true,
	"datasource": true, "datasource_list": true, "vendor_data": true, "write_metadata": true,
}

// parseUserData lit user-data. Seul le format #cloud-config est accepté.
func parseUserData(data []byte, p *Plan, ev *events) {
	if len(data) == 0 {
		ev.info("userdata.absent")
		return
	}
	if len(data) > MaxUserData {
		ev.alert("userdata.refused", "reason", "too_large")
		return
	}
	first, _, _ := bytes.Cut(data, []byte("\n"))
	if h := strings.TrimRight(string(first), " \t\r"); h != "#cloud-config" {
		ev.alert("userdata.refused", "reason", userDataFormat(data))
		return
	}
	root, err := parseYAML(data)
	if err != nil {
		e := asError(err)
		ev.alert("userdata.refused", "reason", e.Code, "line", strconv.Itoa(e.Line))
		return
	}
	kv, perr := pairs(root)
	if perr != nil {
		ev.alert("userdata.refused", "reason", perr.Code)
		return
	}
	var hostname, fqdn string
	for _, e := range kv {
		switch e.key {
		case "hostname", "fqdn":
			s, _ := str(e.val)
			h, why := CheckHostname(s)
			if why != "" {
				ev.alert("key.refused", "key", e.key, "reason", why)
				continue
			}
			if e.key == "fqdn" {
				fqdn = h
			} else {
				hostname = h
			}
		case "write_files":
			parseWriteFiles(e.val, p, ev)
		case "bootcmd":
			p.BootCmd = parseCommands("bootcmd", e.val, ev)
		case "runcmd":
			p.RunCmd = parseCommands("runcmd", e.val, ev)
		case "cloison":
			parseCloison(e.val, p, ev)
		default:
			if reason, ok := keyRefused[e.key]; ok {
				ev.alert("key.refused", "key", e.key, "reason", reason)
			} else if keyUnsupported[e.key] {
				ev.info("key.ignored", "key", e.key, "reason", "unsupported")
			} else {
				ev.info("key.ignored", "key", safeKey(e.key), "reason", "unknown")
			}
		}
	}
	// Comme cloud-init sur FreeBSD, fqdn l'emporte sur hostname ; mais un nom avec
	// domaine est refusé plus haut, et seul un nom court valide est retenu.
	if fqdn != "" {
		hostname = fqdn
	}
	if hostname != "" {
		p.Hostname = hostname
		ev.info("hostname.accepted", "source", "user-data", "hostname", hostname)
	}
}

// userDataFormat nomme le format refusé, sans rien citer du contenu.
func userDataFormat(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte("#!")):
		return "script_unsupported"
	case bytes.HasPrefix(data, []byte("#include")):
		return "include_unsupported"
	case bytes.HasPrefix(data, []byte("Content-Type:")), bytes.HasPrefix(data, []byte("MIME-Version:")),
		bytes.HasPrefix(data, []byte("From ")):
		return "mime_unsupported"
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return "compressed_unsupported"
	case bytes.HasPrefix(data, []byte("#cloud-boothook")), bytes.HasPrefix(data, []byte("#cloud-config-archive")),
		bytes.HasPrefix(data, []byte("## template:")), bytes.HasPrefix(data, []byte("#part-handler")):
		return "format_unsupported"
	}
	return "not_cloud_config"
}

// parseWriteFiles lit write_files. Une entrée invalide est refusée seule.
func parseWriteFiles(n *yaml.Node, p *Plan, ev *events) {
	list, err := items(n)
	if err != nil {
		ev.alert("key.refused", "key", "write_files", "reason", err.Code)
		return
	}
	for idx, it := range list {
		index := strconv.Itoa(idx)
		if len(p.WriteFiles) >= MaxWriteFiles {
			ev.alert("write_file.refused", "index", index, "reason", "too_many")
			continue
		}
		f, code := parseWriteFile(it)
		if code != "" {
			ev.alert("write_file.refused", "index", index, "reason", code)
			continue
		}
		p.WriteFiles = append(p.WriteFiles, f)
	}
}

func parseWriteFile(n *yaml.Node) (WriteFile, string) {
	f := WriteFile{Mode: 0o644, Owner: "root", Group: "wheel"}
	kv, err := pairs(n)
	if err != nil || n == nil {
		return f, "not_a_mapping"
	}
	encoding := ""
	var content *yaml.Node
	for _, e := range kv {
		switch e.key {
		case "path":
			s, ok := str(e.val)
			if !ok || !validPath(s) {
				return f, "path_invalid"
			}
			f.Path = s
		case "content":
			content = e.val
		case "encoding":
			s, _ := str(e.val)
			switch strings.ToLower(s) {
			case "", "text/plain":
			case "b64", "base64":
				encoding = "b64"
			default: // gzip et variantes : lot suivant
				return f, "encoding_unsupported"
			}
		case "permissions":
			s, ok := str(e.val)
			if !ok {
				return f, "permissions_invalid"
			}
			s = strings.TrimPrefix(s, "0o")
			m, perr := strconv.ParseUint(s, 8, 32)
			if perr != nil || m > 0o777 {
				return f, "permissions_invalid"
			}
			f.Mode = uint32(m)
		case "owner":
			s, _ := str(e.val)
			u, g, both := strings.Cut(s, ":")
			if !accountRe.MatchString(u) || (both && !accountRe.MatchString(g)) {
				return f, "owner_invalid"
			}
			f.Owner = u
			if both {
				f.Group = g
			}
		case "append":
			b, ok := boolean(e.val)
			if !ok {
				return f, "append_invalid"
			}
			f.Append = b
		case "defer":
			if b, ok := boolean(e.val); !ok || b {
				return f, "defer_unsupported"
			}
		default:
			return f, "unknown_key"
		}
	}
	if f.Path == "" {
		return f, "path_missing"
	}
	if !isNull(content) {
		if content.Kind != yaml.ScalarNode {
			return f, "content_invalid"
		}
		raw := content.Value
		if content.ShortTag() == "!!binary" {
			encoding = "b64"
			raw = strings.Join(strings.Fields(raw), "")
		}
		if len(raw) > 2*MaxFileContent {
			return f, "content_too_large"
		}
		if encoding == "b64" {
			dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
			if derr != nil {
				return f, "content_base64_invalid"
			}
			f.Content = dec
		} else {
			f.Content = []byte(raw)
		}
	}
	if len(f.Content) > MaxFileContent {
		return f, "content_too_large"
	}
	if f.Content == nil {
		f.Content = []byte{}
	}
	return f, ""
}

// parseCommands lit bootcmd ou runcmd : chaque entrée est une ligne de shell ou une
// liste d'arguments. Une liste mal formée est refusée en entier.
func parseCommands(kind string, n *yaml.Node, ev *events) []Command {
	list, err := items(n)
	if err != nil {
		ev.alert("key.refused", "key", kind, "reason", err.Code)
		return nil
	}
	if len(list) > MaxCommands {
		ev.alert("key.refused", "key", kind, "reason", "too_many")
		return nil
	}
	var out []Command
	for _, it := range list {
		var c Command
		switch it.Kind {
		case yaml.ScalarNode:
			s, ok := str(it)
			if !ok {
				ev.alert("key.refused", "key", kind, "reason", "command_invalid")
				return nil
			}
			c.Shell = s
		case yaml.SequenceNode:
			for _, a := range it.Content {
				s, ok := str(a)
				if !ok {
					ev.alert("key.refused", "key", kind, "reason", "command_invalid")
					return nil
				}
				c.Argv = append(c.Argv, s)
			}
		default:
			ev.alert("key.refused", "key", kind, "reason", "command_invalid")
			return nil
		}
		if !c.valid() {
			ev.alert("key.refused", "key", kind, "reason", "command_invalid")
			return nil
		}
		out = append(out, c)
	}
	return out
}
