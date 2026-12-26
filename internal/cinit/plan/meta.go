// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"bytes"
	"encoding/json"
)

// Clés de métadonnées qui portent un secret ou un moyen d'accès : refusées
// (le compte initial est créé sur la console, ADR-0018 ; aucun SSH, ADR-0029).
var metaRefused = map[string]string{
	"public-keys": "no_ssh", "public_keys": "no_ssh", "keys": "no_ssh",
	"admin_pass": "credential", "password": "credential",
	"random_seed": "credential",
}

// parseNoCloudMeta lit meta-data (YAML) : instance-id et local-hostname.
func parseNoCloudMeta(data []byte, p *Plan, ev *events) {
	if len(data) > MaxMetaData {
		ev.alert("datasource.refused", "reason", "metadata_too_large")
		return
	}
	root, err := parseYAML(data)
	if err != nil {
		e := asError(err)
		ev.alert("datasource.refused", "reason", e.Code, "file", "meta-data")
		return
	}
	kv, perr := pairs(root)
	if perr != nil {
		ev.alert("datasource.refused", "reason", perr.Code, "file", "meta-data")
		return
	}
	var id, host string
	for _, e := range kv {
		switch e.key {
		case "instance-id", "instance_id":
			id, _ = str(e.val)
		case "local-hostname", "local_hostname", "hostname":
			host, _ = str(e.val)
		default:
			metaOther(e.key, ev)
		}
	}
	finishMeta(id, host, p, ev)
}

// parseConfigDriveMeta lit meta_data.json (OpenStack) : uuid et hostname.
func parseConfigDriveMeta(data []byte, p *Plan, ev *events) {
	if len(data) > MaxMetaData {
		ev.alert("datasource.refused", "reason", "metadata_too_large")
		return
	}
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&m); err != nil {
		ev.alert("datasource.refused", "reason", "json_syntax", "file", "meta_data.json")
		return
	}
	var id, host string
	for _, k := range sortedKeys(m) {
		switch k {
		case "uuid":
			_ = json.Unmarshal(m[k], &id)
		case "hostname":
			_ = json.Unmarshal(m[k], &host)
		default:
			metaOther(k, ev)
		}
	}
	finishMeta(id, host, p, ev)
}

func metaOther(key string, ev *events) {
	if reason, ok := metaRefused[key]; ok {
		ev.alert("metadata.key.refused", "key", key, "reason", reason)
		return
	}
	ev.info("metadata.key.ignored", "key", safeKey(key), "reason", "unsupported")
}

func finishMeta(id, host string, p *Plan, ev *events) {
	if !ValidInstanceID(id) {
		ev.alert("datasource.refused", "reason", "instance_id_invalid")
		return
	}
	p.InstanceID = id
	if host == "" {
		return
	}
	if h, ok := NormalizeHostname(host); ok {
		p.Hostname = h
	} else {
		ev.alert("hostname.refused", "source", "meta-data", "reason", "invalid")
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Tri par insertion : peu de clés, pas d'import supplémentaire.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
