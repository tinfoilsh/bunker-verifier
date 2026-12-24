package bunkerverifier

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	slsa "github.com/in-toto/attestation/go/predicates/provenance/v1"
	sigverify "github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
)

// The same workflow may produce several assets. Bind the signed artifact
// name and digest together and check the run against the verified certificate.
type buildExpectation struct {
	repo, workflow, ref, subject string
	digest                       [sha256.Size]byte
}

func expectedBuild(repo, workflow, ref string, digest [sha256.Size]byte) (buildExpectation, error) {
	if !officialRepo(repo) {
		return buildExpectation{}, errors.New("unexpected release repository")
	}
	tag, tagged := strings.CutPrefix(ref, releaseTagRef)
	var subject string
	switch {
	case workflow == policy.ImageWorkflow && ref == policy.ImageRef:
		subject = policy.ImageRegistry + repo
	case workflow == policy.TemplateWorkflow && tagged && tagPattern.MatchString(tag):
		subject = policy.TemplateName
	default:
		return buildExpectation{}, errors.New("unexpected release workflow or ref")
	}
	return buildExpectation{repo: repo, workflow: workflow, ref: ref, subject: subject, digest: digest}, nil
}

func (b buildExpectation) signer() string {
	return workflowSAN(b.repo, b.workflow, b.ref)
}

func (b buildExpectation) check(result *sigverify.VerificationResult) error {
	if result == nil || result.Signature == nil || result.Signature.Certificate == nil {
		return errors.New("missing verified build certificate")
	}
	cert := result.Signature.Certificate
	repository := "https://github.com/" + b.repo
	repoID := policy.RepositoryIDs.Sandbox
	if b.repo == MonitorRepo() {
		repoID = policy.RepositoryIDs.Monitor
	}
	if cert.BuildSignerURI != b.signer() || cert.SourceRepositoryURI != repository ||
		cert.SourceRepositoryIdentifier != repoID || cert.SourceRepositoryOwnerIdentifier != policy.OrganizationID ||
		cert.SourceRepositoryRef != b.ref || cert.BuildTrigger != policy.Trigger ||
		cert.RunnerEnvironment != policy.Runner || !commitPattern.MatchString(cert.SourceRepositoryDigest) ||
		cert.SourceRepositoryDigest != cert.BuildSignerDigest ||
		!strings.HasPrefix(cert.RunInvocationURI, repository+"/actions/runs/") {
		return errors.New("unexpected build certificate")
	}
	statement := result.Statement
	if statement.GetType() != policy.StatementType || statement.GetPredicateType() != policy.PredicateType || statement.GetPredicate() == nil {
		return errors.New("expected a signed SLSA build statement")
	}
	digest := hex.EncodeToString(b.digest[:])
	found := false
	for _, subject := range statement.Subject {
		if subject.GetName() == b.subject && subject.GetDigest()["sha256"] == digest {
			found = true
			break
		}
	}
	if !found {
		return errors.New("unexpected build subject")
	}
	data, err := protojson.Marshal(statement.Predicate)
	if err != nil {
		return fmt.Errorf("reading build predicate: %w", err)
	}
	var provenance slsa.Provenance
	if err := protojson.Unmarshal(data, &provenance); err != nil {
		return fmt.Errorf("decoding build predicate: %w", err)
	}
	definition := provenance.GetBuildDefinition()
	workflow := definition.GetExternalParameters().GetFields()["workflow"].GetStructValue().GetFields()
	github := definition.GetInternalParameters().GetFields()["github"].GetStructValue().GetFields()
	sources := definition.GetResolvedDependencies()
	run := provenance.GetRunDetails()
	if definition.GetBuildType() != policy.BuildType ||
		workflow["repository"].GetStringValue() != repository ||
		workflow["path"].GetStringValue() != ".github/workflows/"+b.workflow ||
		workflow["ref"].GetStringValue() != b.ref ||
		github["repository_id"].GetStringValue() != repoID ||
		github["repository_owner_id"].GetStringValue() != policy.OrganizationID ||
		github["event_name"].GetStringValue() != policy.Trigger ||
		github["runner_environment"].GetStringValue() != policy.Runner ||
		len(sources) == 0 || sources[0].GetUri() != "git+"+repository+"@"+b.ref ||
		sources[0].GetDigest()["gitCommit"] != cert.SourceRepositoryDigest ||
		run.GetBuilder().GetId() != b.signer() || run.GetMetadata().GetInvocationId() != cert.RunInvocationURI {
		return errors.New("signed build statement does not match the release and certificate")
	}
	return nil
}
