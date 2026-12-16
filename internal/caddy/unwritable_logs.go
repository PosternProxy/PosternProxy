package caddy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

// ownLogs are the file logs PosternProxy adds to a configuration. Losing one
// must not stop the server from routing.
var ownLogs = []string{"access", "security", "waf"}

// unwritableLog matches Caddy's refusal of a log whose file it cannot open.
var unwritableLog = regexp.MustCompile(`setting up custom log '([a-z]+)': opening log writer`)

// LoadWithoutUnwritableLogs sends config with load. When Caddy refuses it
// because it cannot open one of PosternProxy's own log files, that log is
// removed and the configuration is sent again, at most once per log. It returns
// the logs left out, sorted. Any other refusal is returned unchanged.
//
// Caddy's answer decides, not a check of the directory: the agent and the
// controller run as other users than Caddy.
func LoadWithoutUnwritableLogs(config []byte, load func([]byte) error) ([]string, error) {
	var off []string
	for {
		err := load(config)
		if err == nil {
			slices.Sort(off)
			return off, nil
		}
		match := unwritableLog.FindStringSubmatch(err.Error())
		if match == nil || !slices.Contains(ownLogs, match[1]) || slices.Contains(off, match[1]) {
			return nil, err
		}
		reduced, removeErr := withoutLog(config, match[1])
		if removeErr != nil {
			return nil, err
		}
		config, off = reduced, append(off, match[1])
	}
}

// withoutLog removes one named log. The default log keeps excluding that log's
// records, so they do not reach the system journal instead.
func withoutLog(config []byte, name string) ([]byte, error) {
	var root, logging, logs map[string]json.RawMessage
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(root["logging"], &logging); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(logging["logs"], &logs); err != nil {
		return nil, err
	}
	if _, ok := logs[name]; !ok {
		return nil, fmt.Errorf("configuration has no log %q", name)
	}
	delete(logs, name)
	var err error
	if logging["logs"], err = json.Marshal(logs); err != nil {
		return nil, err
	}
	if root["logging"], err = json.Marshal(logging); err != nil {
		return nil, err
	}
	return json.Marshal(root)
}
