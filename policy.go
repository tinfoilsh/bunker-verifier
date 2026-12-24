// Package bunkerverifier verifies release provenance and configuration
// bindings before a client opens an attested Bunker or Perimeter session.
package bunkerverifier

import (
	_ "embed"
	"encoding/json"
	"regexp"
)

//go:embed policy.json
var policyJSON []byte

type trustPolicy struct {
	Repositories         struct{ Monitor, Sandbox string }
	RepositoryIDs        struct{ Monitor, Sandbox string }
	OrganizationID       string
	Issuer               string
	Runner               string
	Trigger              string
	BundleType           string
	PayloadType          string
	StatementType        string
	PredicateType        string
	BuildType            string
	MaxBundles           int
	MaxConfigBytes       int
	ConfigDepth          int
	ConfigNodes          int
	JSONConfigMinVersion string
	CommitPattern        string
	TagPattern           string
	ImageWorkflow        string
	ImageRef             string
	TemplateWorkflow     string
	TemplateName         string
	ImageRegistry        string
	Resources            []string
	GPUBuilds            map[string]string
	GPUContainer         map[string]any
	DirectPorts          json.RawMessage
	DirectTLS            string
	DirectMode           string
	InstancePattern      string
	VolumePattern        string
	ImagePattern         string
	HostKey              string
	SessionKey           string
	MaxProofBytes        int
}

var policy = loadPolicy()

func loadPolicy() trustPolicy {
	var p trustPolicy
	if err := json.Unmarshal(policyJSON, &p); err != nil {
		panic(err)
	}
	if p.Issuer == "" || p.Runner == "" || p.ImageRef == "" || p.ImageWorkflow == "" || p.TemplateWorkflow == "" ||
		p.RepositoryIDs.Monitor == "" || p.RepositoryIDs.Sandbox == "" || p.OrganizationID == "" || p.ConfigNodes <= 0 ||
		p.JSONConfigMinVersion == "" ||
		p.Trigger == "" || p.BundleType == "" || p.PayloadType == "" || p.StatementType == "" || p.BuildType == "" ||
		p.PredicateType == "" || p.MaxBundles <= 0 || p.MaxConfigBytes <= 0 || p.ConfigDepth <= 0 || p.CommitPattern == "" || p.TagPattern == "" ||
		p.TemplateName == "" || p.ImageRegistry == "" || p.Repositories.Sandbox == "" || p.Repositories.Monitor == "" ||
		p.InstancePattern == "" || p.VolumePattern == "" || p.ImagePattern == "" || p.HostKey == "" || p.SessionKey == "" ||
		p.MaxProofBytes <= 0 || len(p.DirectPorts) == 0 || p.DirectTLS == "" || p.DirectMode == "" ||
		len(p.Resources) == 0 || len(p.GPUBuilds) == 0 || len(p.GPUContainer) == 0 {
		panic("incomplete Bunker trust policy")
	}
	return p
}

var (
	instancePattern = regexp.MustCompile(policy.InstancePattern)
	pinnedImage     = regexp.MustCompile(policy.ImagePattern)
	commitPattern   = regexp.MustCompile(policy.CommitPattern)
	tagPattern      = regexp.MustCompile(policy.TagPattern)
)

// SandboxRepo and MonitorRepo identify the repositories accepted by the
// official release verifier.
func SandboxRepo() string { return policy.Repositories.Sandbox }
func MonitorRepo() string { return policy.Repositories.Monitor }

func ValidInstanceID(id string) bool { return instancePattern.MatchString(id) }
