package certstore

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

type Material struct {
	ID         int64
	Provenance string
	KeyID      string
	Pair       Pair
}

type certLoader struct {
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
	Tags        []string `json:"tags,omitempty"`
}

// StageConfig rewrites only managed certificate loaders, retaining other Caddy
// fields. The manifest must account for every file loader and every delivered key.
func StageConfig(raw json.RawMessage, material []Material, root string) (json.RawMessage, map[string]bool, error) {
	var config map[string]json.RawMessage
	if err := json.Unmarshal(raw, &config); err != nil || config == nil {
		return nil, nil, fmt.Errorf("invalid full Caddy configuration")
	}
	var apps, tlsApp, certificates map[string]json.RawMessage
	if err := decodeObject(config["apps"], &apps); err != nil {
		return nil, nil, err
	}
	if err := decodeObject(apps["tls"], &tlsApp); err != nil {
		return nil, nil, err
	}
	if err := decodeObject(tlsApp["certificates"], &certificates); err != nil {
		return nil, nil, err
	}
	var files []certLoader
	if len(certificates["load_files"]) > 0 {
		if err := json.Unmarshal(certificates["load_files"], &files); err != nil {
			return nil, nil, err
		}
	}
	byName, err := indexMaterial(material)
	if err != nil {
		return nil, nil, err
	}
	keep, err := rewriteCertLoaders(files, byName, root)
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range byName {
		if err := stageMaterialEntry(root, entry); err != nil {
			return nil, nil, err
		}
	}
	if len(files) > 0 {
		if err := writeLoadFiles(config, apps, tlsApp, certificates, files); err != nil {
			return nil, nil, err
		}
	}
	result, err := json.Marshal(config)
	return result, keep, err
}

func rewriteCertLoaders(files []certLoader, byName map[string]Material, root string) (map[string]bool, error) {
	keep := make(map[string]bool)
	for n, file := range files {
		certPath := strings.ReplaceAll(file.Certificate, `\`, "/")
		keyPath := strings.ReplaceAll(file.Key, `\`, "/")
		name := filepath.Base(filepath.Dir(filepath.FromSlash(certPath)))
		if filepath.Base(filepath.FromSlash(certPath)) != "cert.pem" || filepath.Base(filepath.FromSlash(keyPath)) != "key.pem" || filepath.Dir(filepath.FromSlash(certPath)) != filepath.Dir(filepath.FromSlash(keyPath)) {
			return nil, fmt.Errorf("invalid managed certificate paths")
		}
		if _, ok := byName[name]; !ok || keep[name] {
			return nil, fmt.Errorf("certificate loader has no unique manifest entry")
		}
		keep[name] = true
		files[n].Certificate = filepath.Join(root, name, "cert.pem")
		files[n].Key = filepath.Join(root, name, "key.pem")
	}
	if len(keep) != len(byName) {
		return nil, fmt.Errorf("unreferenced private material in certificate manifest")
	}
	return keep, nil
}

func stageMaterialEntry(root string, entry Material) error {
	if entry.Provenance == ProvenanceManaged {
		_, err := StageRuntimeManaged(root, entry.ID, entry.KeyID, entry.Pair)
		return err
	}
	_, err := StageRuntime(root, entry.ID, entry.Pair)
	return err
}

func writeLoadFiles(config, apps, tlsApp, certificates map[string]json.RawMessage, files []certLoader) error {
	var err error
	if certificates["load_files"], err = json.Marshal(files); err != nil {
		return err
	}
	if tlsApp["certificates"], err = json.Marshal(certificates); err != nil {
		return err
	}
	if apps["tls"], err = json.Marshal(tlsApp); err != nil {
		return err
	}
	config["apps"], err = json.Marshal(apps)
	return err
}

// indexMaterial validates the delivered certificate material and indexes it by
// managed certificate name, rejecting non-positive, duplicate, or invalid
// identities and duplicate material.
func indexMaterial(material []Material) (map[string]Material, error) {
	type materialKey struct {
		prov string
		id   int64
	}
	byName := make(map[string]Material)
	ids := make(map[materialKey]bool)
	for _, entry := range material {
		prov := entry.Provenance
		if prov == "" {
			prov = ProvenanceCustom
		}
		if prov != ProvenanceCustom && prov != ProvenanceManaged {
			return nil, fmt.Errorf("invalid certificate provenance")
		}
		key := materialKey{prov: prov, id: entry.ID}
		if entry.ID <= 0 || ids[key] {
			return nil, fmt.Errorf("invalid certificate identity")
		}
		ids[key] = true
		if _, err := Validate(entry.Pair, nil); err != nil {
			return nil, err
		}
		var name string
		if prov == ProvenanceManaged {
			if err := ValidateKeyID(entry.KeyID); err != nil {
				return nil, err
			}
			name = ManagedName(entry.ID, entry.Pair.Certificate, entry.KeyID)
		} else {
			name = Name(entry.ID, entry.Pair)
		}
		if _, exists := byName[name]; exists {
			return nil, fmt.Errorf("duplicate certificate material")
		}
		byName[name] = entry
	}
	return byName, nil
}

func decodeObject(raw json.RawMessage, dest *map[string]json.RawMessage) error {
	*dest = make(map[string]json.RawMessage)
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dest); err != nil || *dest == nil {
		return fmt.Errorf("invalid Caddy configuration object")
	}
	return nil
}
