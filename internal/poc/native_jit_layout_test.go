package poc

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeJITLayout(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString
	valid := `{"WorkFolder":"_work","Ephemeral":true,"DisableUpdate":true}`
	makeConfig := func(settings string, change func(map[string]string)) string {
		m := map[string]string{".runner": enc([]byte(settings)), ".credentials": enc([]byte("synthetic")), ".credentials_rsaparams": enc([]byte("synthetic"))}
		if change != nil {
			change(m)
		}
		b, _ := json.Marshal(m)
		return enc(b)
	}
	good := makeConfig(valid, nil)
	cases := []struct {
		name, value string
		ok          bool
	}{
		{"valid", good, true},
		{"bom", makeConfig("\ufeff"+valid, nil), true},
		{"empty", "", false},
		{"oversized", strings.Repeat("A", 65537), false},
		{"newline", good + "\n", false},
		{"outer trailing", enc([]byte(`{} {}`)), false},
		{"outer duplicate", enc([]byte(`{".runner":"A",".runner":"B"}`)), false},
		{"extra path", makeConfig(valid, func(m map[string]string) { m["bin/Runner.Listener"] = m[".runner"] }), false},
		{"traversal", makeConfig(valid, func(m map[string]string) { m["../outside"] = m[".runner"]; delete(m, ".runner") }), false},
		{"case alias", makeConfig(valid, func(m map[string]string) { m[".RUNNER"] = m[".runner"]; delete(m, ".runner") }), false},
		{"missing", makeConfig(valid, func(m map[string]string) { delete(m, ".credentials") }), false},
		{"invalid inner", makeConfig(valid, func(m map[string]string) { m[".credentials"] = "!" }), false},
		{"empty inner", makeConfig(valid, func(m map[string]string) { m[".credentials"] = "" }), false},
		{"work path", makeConfig(strings.Replace(valid, "_work", "../escape", 1), nil), false},
		{"not ephemeral", makeConfig(strings.Replace(valid, "true", "false", 1), nil), false},
		{"update enabled", makeConfig(strings.Replace(valid, `"DisableUpdate":true`, `"DisableUpdate":false`, 1), nil), false},
		{"missing update", makeConfig(`{"WorkFolder":"_work","Ephemeral":true}`, nil), false},
		{"duplicate settings", makeConfig(`{"WorkFolder":"_work","workfolder":"/tmp","Ephemeral":true,"DisableUpdate":true}`, nil), false},
		{"trailing settings", makeConfig(valid+"{}", nil), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateNativeJITLayout(c.value)
			if (err == nil) != c.ok {
				t.Fatal("unexpected layout decision")
			}
			if err != nil && err.Error() != "native JIT layout denied; retain reservation" {
				t.Fatal("unexpected diagnostic")
			}
		})
	}
}
