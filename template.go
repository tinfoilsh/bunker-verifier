package bunkerverifier

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"

	tinfoilconfig "github.com/tinfoilsh/tinfoil-config"
	"github.com/tinfoilsh/tinfoil-config/yamlconfig"
	"go.yaml.in/yaml/v3"
)

const (
	maxSafeInteger         = 1<<53 - 1
	templateEnvPath        = "containers.env."
	templateVolumeSizePath = "volumes.size"
)

// Sizes a bunker deployed from its own config chooses; its host bounds them.
var customResources = policy.Resources

var customGPUContainer = policy.GPUContainer

// cvmimage releases each CVM version as a CPU build and a GPU build with this suffix.
const cvmGPUBuild = "+gpu"

// A volume a bunker deployed from its own config may add beside the release's: data only, mounted at /mnt/<name>.
var extraVolume = regexp.MustCompile(policy.VolumePattern)

var sha256DigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	releaseDirectSettings = fmt.Sprintf(`{"cvm-network":{"inbound-ports":%s}}`, policy.DirectPorts)
	releaseCertProxyTLS   = fmt.Sprintf(`{"shim":{"tls-mode":%q}}`, policy.DirectTLS)
)

// CheckTemplate compares a deployment to a supplied release template. It
// does not authenticate the template or image. Use Releases.Verify before
// trusting a deployment.
func CheckTemplate(template []byte, row Deployment, custom bool) error {
	_, err := checkedConfig(template, row, custom)
	return err
}

func checkedConfig(template []byte, row Deployment, custom bool) (*tinfoilconfig.Config, error) {
	if row.Repo != SandboxRepo() && (custom || row.Repo != MonitorRepo()) {
		return nil, errors.New("unexpected workload configuration")
	}
	if len(template) == 0 || len(template) > policy.MaxConfigBytes || len(row.Config) == 0 || len(row.Config) > policy.MaxConfigBytes {
		return nil, errors.New("invalid template or deployment length")
	}
	if err := renderedRelease(template, row, custom); err != nil {
		return nil, err
	}
	// Apply the guest's schema, including the version-specific encoding,
	// after matching the deployment to its trusted template.
	return yamlconfig.Decode([]byte(row.Config), tinfoilconfig.Options{})
}

// renderedRelease reports an error unless row's config is the release template
// with only its parameters bound.
func renderedRelease(template []byte, row Deployment, custom bool) error {
	env, err := MeasuredEnvironment(row.Config)
	if err != nil {
		return err
	}
	if row.Repo == SandboxRepo() && env[DirectEnv] != "" && env[DirectEnv] != policy.DirectMode {
		return errors.New("invalid bunker connection mode")
	}
	if isJSONConfig([]byte(row.Config)) {
		var document yaml.Node
		if err := readYAML(template, &document); err != nil {
			return err
		}
		return renderedJSONRelease(template, row, env, custom)
	}
	var want, got yaml.Node
	if err := errors.Join(readYAML(template, &want), readYAML([]byte(row.Config), &got)); err != nil {
		return err
	}
	if row.Repo == SandboxRepo() {
		if err := bunkerTemplate(&want, &got, env); err != nil {
			return err
		}
	}
	if !rendered(&want, &got, "") {
		return errors.New("its config differs from the release template")
	}
	return nil
}

// renderedJSONRelease is renderedRelease for a row whose config is JSON. The
// release template is YAML, so its translation is what the config must match.
func renderedJSONRelease(template []byte, row Deployment, env map[string]string, custom bool) error {
	translated, err := yamlconfig.ToJSON(template, tinfoilconfig.Options{})
	if err != nil {
		return fmt.Errorf("translating the release template: %w", err)
	}
	var want, got map[string]any
	if err := errors.Join(json.Unmarshal(translated, &want), readJSONConfig(row.Config, &got)); err != nil {
		return err
	}
	takeOwnChoices(want, got, custom)
	if row.Repo == SandboxRepo() || custom {
		if err := bunkerJSONTemplate(want, got, env); err != nil {
			return err
		}
	}
	if !renderedJSON(want, got, "") {
		if custom {
			return errors.New("its config differs from the latest release template beyond its resources, image and CVM")
		}
		return errors.New("its config differs from the release template")
	}
	return nil
}

// bunkerTemplate sets in want how a bunker's YAML config may differ from its
// release template.
func bunkerTemplate(want, got *yaml.Node, env map[string]string) error {
	var direct, certProxy yaml.Node
	if err := errors.Join(yaml.Unmarshal([]byte(releaseDirectSettings), &direct), yaml.Unmarshal([]byte(releaseCertProxyTLS), &certProxy)); err != nil {
		return err
	}
	if env[DirectEnv] == policy.DirectMode && len(want.Content) == 1 {
		overlay(want.Content[0], direct.Content[0])
		// Bunkers created before the owner relay still carry cert-proxy.
		if !rendered(want, got, "") {
			overlay(want.Content[0], certProxy.Content[0])
		}
	}
	return nil
}

// bunkerJSONTemplate is bunkerTemplate for a JSON config, where a bunker also
// picks its own choices.
func bunkerJSONTemplate(want, got map[string]any, env map[string]string) error {
	var direct, certProxy map[string]any
	if err := errors.Join(json.Unmarshal([]byte(releaseDirectSettings), &direct), json.Unmarshal([]byte(releaseCertProxyTLS), &certProxy)); err != nil {
		return err
	}
	if env[DirectEnv] == policy.DirectMode {
		overlayJSON(want, direct)
		// Bunkers created before the owner relay still carry cert-proxy.
		if !renderedJSON(want, got, "") {
			overlayJSON(want, certProxy)
		}
	}
	return nil
}

// takeOwnChoices sets in want what a bunker picks for itself in got: its sizes
// and the CPU or GPU build of want's CVM version, and, when deployed from its
// own config, its image and extra volumes. Attestation checks the CVM build and
// verifyRelease the image.
func takeOwnChoices(want, got map[string]any, custom bool) {
	build, _ := got["cvm-version"].(string)
	release, _ := want["cvm-version"].(string)
	if got["gpus"] != nil {
		gpuAccepted := false
		if gpu, known := policy.GPUBuilds[release]; known {
			gpuAccepted = build == gpu
		} else {
			pinned, cpuDigest, cpuOK := strings.Cut(release, "@sha256:")
			built, gpuDigest, gpuOK := strings.Cut(build, "@sha256:")
			gpuAccepted = cpuOK && gpuOK && pinned != "" && built == pinned+cvmGPUBuild && sha256DigestPattern.MatchString(gpuDigest) && gpuDigest != cpuDigest
		}
		if !gpuAccepted {
			return
		}
		want["cvm-version"] = build
	}
	for _, name := range customResources {
		if size, ok := got[name].(float64); ok && size >= 1 && size <= maxSafeInteger && math.Trunc(size) == size {
			want[name] = size
		}
	}
	wanted, _ := want["containers"].([]any)
	running, _ := got["containers"].([]any)
	if len(wanted) == 1 && len(running) == 1 {
		container, ok := wanted[0].(map[string]any)
		deployed, valid := running[0].(map[string]any)
		if !ok || !valid {
			return
		}
		if want["gpus"] != nil {
			overlayJSON(container, customGPUContainer)
		}
		if !custom {
			return
		}
		container["image"] = deployed["image"]
		volumes, _ := want["volumes"].([]any)
		mounts, _ := container["persistent_volumes"].([]any)
		added, _ := got["volumes"].([]any)
		for _, volume := range added[min(len(volumes), len(added)):] {
			entry, _ := volume.(map[string]any)
			name, _ := entry["name"].(string)
			if !extraVolume.MatchString(name) || slices.ContainsFunc(volumes, func(v any) bool {
				declared, ok := v.(map[string]any)
				return !ok || declared["name"] == name
			}) {
				break
			}
			volumes = append(volumes, map[string]any{"name": name})
			mounts = append(mounts, name+":/mnt/"+name)
		}
		want["volumes"], container["persistent_volumes"] = volumes, mounts
	}
}

func readYAML(data []byte, out *yaml.Node) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return errors.New("expected one YAML document")
	}
	remaining := policy.ConfigNodes
	return checkYAML(out, 1, &remaining)
}

func checkYAML(node *yaml.Node, depth int, remaining *int) error {
	*remaining--
	if *remaining < 0 || depth > policy.ConfigDepth || node.Kind == yaml.AliasNode || node.Anchor != "" || node.Tag == "!!merge" {
		return errors.New("expected plain YAML")
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return errors.New("expected distinct string keys in YAML")
			}
			if seen[key.Value] {
				return fmt.Errorf("duplicate configuration key %q", key.Value)
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if err := checkYAML(child, depth+1, remaining); err != nil {
			return err
		}
	}
	return nil
}

// readJSONConfig decodes a JSON config, which must be in its one byte form so
// that no other reader takes its bytes differently.
func readJSONConfig(raw string, out any) error {
	if err := tinfoilconfig.CheckJSONForm([]byte(raw)); err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	return json.Unmarshal([]byte(raw), out)
}

// rendered reports whether got is the template want with only its parameters bound.
func rendered(want, got *yaml.Node, path string) bool {
	if want.Kind != got.Kind || want.Tag != got.Tag || len(want.Content) != len(got.Content) {
		return false
	}
	parameter := want.Value == "" && environmentParameter(path) || path == templateVolumeSizePath
	if want.Value != got.Value && !parameter {
		return false
	}
	for i, child := range want.Content {
		at := path
		if want.Kind == yaml.MappingNode && i%2 == 1 {
			at = strings.TrimPrefix(path+"."+want.Content[i-1].Value, ".")
		}
		if !rendered(child, got.Content[i], at) {
			return false
		}
	}
	return true
}

// renderedJSON is rendered for the values of two JSON configs. Members are
// matched by name, and a parameter is bound to a string.
func renderedJSON(want, got any, path string) bool {
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for name, value := range want {
			member, ok := got[name]
			if !ok || !renderedJSON(value, member, strings.TrimPrefix(path+"."+name, ".")) {
				return false
			}
		}
		return true
	case []any:
		got, ok := got.([]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for i, item := range want {
			if !renderedJSON(item, got[i], path) {
				return false
			}
		}
		return true
	case string:
		got, ok := got.(string)
		parameter := want == "" && environmentParameter(path) || path == templateVolumeSizePath
		return ok && (want == got || parameter)
	}
	return want == got
}

func environmentParameter(path string) bool {
	switch path {
	case templateEnvPath + OwnerEnv, templateEnvPath + InstanceEnv, templateEnvPath + DirectEnv, templateEnvPath + "MONITOR_OWNER_PUBLIC_KEY":
		return true
	}
	return false
}

func overlay(node, patch *yaml.Node) {
	if node.Kind != yaml.MappingNode || patch.Kind != yaml.MappingNode {
		*node = *patch
		return
	}
	for i := 0; i < len(patch.Content); i += 2 {
		j := 0
		for j < len(node.Content) && node.Content[j].Value != patch.Content[i].Value {
			j += 2
		}
		if j < len(node.Content) {
			overlay(node.Content[j+1], patch.Content[i+1])
		} else {
			node.Content = append(node.Content, patch.Content[i:i+2]...)
		}
	}
}

// overlayJSON is overlay for the values of JSON configs.
func overlayJSON(node, patch map[string]any) {
	for name, value := range patch {
		existing, mapping := node[name].(map[string]any)
		members, merge := value.(map[string]any)
		if mapping && merge {
			overlayJSON(existing, members)
		} else {
			node[name] = value
		}
	}
}

// MeasuredEnvironment reads the measured values, rejecting ambiguous names.
// These values are untrusted until the deployment has been verified.
func MeasuredEnvironment(raw string) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > policy.MaxConfigBytes {
		return nil, errors.New("invalid deployment length")
	}
	if isJSONConfig([]byte(raw)) {
		return measuredJSONEnvironment(raw)
	}
	var document yaml.Node
	if err := readYAML([]byte(raw), &document); err != nil {
		return nil, err
	}
	var config struct{ Containers []struct{ Env []yaml.Node } }
	if err := document.Decode(&config); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, container := range config.Containers {
		for _, entry := range container.Env {
			if entry.Kind == yaml.ScalarNode {
				continue
			}
			if entry.Kind != yaml.MappingNode || len(entry.Content) != 2 || entry.Content[1].Tag != "!!str" {
				return nil, errors.New("workload requires explicit measured environment mappings")
			}
			name, value := entry.Content[0].Value, entry.Content[1].Value
			if _, seen := values[name]; seen {
				return nil, fmt.Errorf("workload environment %s is ambiguous", name)
			}
			values[name] = value
		}
	}
	return values, nil
}

// measuredJSONEnvironment is measuredEnvironment for a JSON config, whose
// literal values are the text a container receives.
func measuredJSONEnvironment(raw string) (map[string]string, error) {
	var config struct {
		Containers []struct {
			Env []jsontext.Value `json:"env"`
		} `json:"containers"`
	}
	if err := readJSONConfig(raw, &config); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, container := range config.Containers {
		for _, entry := range container.Env {
			if entry.Kind() == jsontext.KindString {
				continue
			}
			var mapping map[string]*string
			if json.Unmarshal(entry, &mapping) != nil || len(mapping) != 1 {
				return nil, errors.New("workload requires explicit measured environment mappings")
			}
			for name, value := range mapping {
				if value == nil {
					return nil, errors.New("workload requires explicit measured environment mappings")
				}
				if _, seen := values[name]; seen {
					return nil, fmt.Errorf("workload environment %s is ambiguous", name)
				}
				values[name] = *value
			}
		}
	}
	return values, nil
}

func isJSONConfig(data []byte) bool {
	var pin struct {
		Version *string `json:"cvm-version"`
	}
	return json.Unmarshal(data, &pin) == nil && pin.Version != nil && tinfoilconfig.RequiresJSON(*pin.Version)
}
