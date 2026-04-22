package tools

import "testing"

// Test descriptors. Hand-rolled (not reading from real runners) so the
// validator tests stay independent of tool migration state.
var (
	dSubfinder = ToolDescriptor{
		Name:    "subfinder",
		Inputs:  []InputContract{{Type: "domain", Required: true}},
		Outputs: []OutputContract{{Type: "subdomains"}},
	}
	dHttpx = ToolDescriptor{
		Name:    "httpx",
		Inputs:  []InputContract{{Type: "subdomains", Required: true}},
		Outputs: []OutputContract{{Type: "subdomains"}, {Type: "urls"}, {Type: "technologies"}},
	}
	dNuclei = ToolDescriptor{
		Name: "nuclei",
		Inputs: []InputContract{
			{Type: "subdomains", Required: false, Filter: &InputFilter{AliveOnly: true}},
			{Type: "urls", Required: false},
			{Type: "credential", Required: false},
		},
		Outputs: []OutputContract{{Type: "vulnerabilities"}},
	}
	dSqlmap = ToolDescriptor{
		Name: "sqlmap",
		Inputs: []InputContract{
			{Type: "injection_point", Required: true, MinCount: 1},
			{Type: "credential", Required: false},
		},
		Outputs: []OutputContract{{Type: "vulnerabilities"}, {Type: "secrets"}},
	}
	dWhois = ToolDescriptor{
		Name:    "whois",
		Inputs:  []InputContract{{Type: "domain", Required: true}},
		Outputs: []OutputContract{{Type: "whois"}},
	}
)

func TestValidateEdge_ValidDirect(t *testing.T) {
	// subfinder produces subdomains; httpx requires subdomains.
	got := ValidateEdge(dSubfinder, dHttpx)
	if got.Status != EdgeValid {
		t.Fatalf("expected EdgeValid, got %q (reasons: %v)", got.Status, got.Reasons)
	}
	if len(got.Matched) != 1 || got.Matched[0] != "subdomains" {
		t.Fatalf("expected Matched=[subdomains], got %v", got.Matched)
	}
}

func TestValidateEdge_InvalidUnmet(t *testing.T) {
	// subfinder produces subdomains; sqlmap requires injection_point.
	got := ValidateEdge(dSubfinder, dSqlmap)
	if got.Status != EdgeInvalid {
		t.Fatalf("expected EdgeInvalid, got %q", got.Status)
	}
	if len(got.Unmet) != 1 || got.Unmet[0] != "injection_point" {
		t.Fatalf("expected Unmet=[injection_point], got %v", got.Unmet)
	}
	if len(got.Reasons) == 0 {
		t.Fatal("expected at least one human-readable reason")
	}
}

func TestValidateEdge_UnrelatedButAllowed(t *testing.T) {
	// whois → subfinder: whois produces "whois"; subfinder only requires
	// "domain" (implicit). No overlap, but subfinder doesn't *need*
	// anything from whois. The edge is Unrelated — not fatal, just useless.
	got := ValidateEdge(dWhois, dSubfinder)
	if got.Status != EdgeUnrelated {
		t.Fatalf("expected EdgeUnrelated, got %q (reasons: %v)", got.Status, got.Reasons)
	}
}

func TestValidateEdge_AllOptionalInputsDontBlock(t *testing.T) {
	// httpx → nuclei: httpx produces subdomains+urls+technologies; nuclei
	// accepts subdomains and urls (both optional). Direct match.
	got := ValidateEdge(dHttpx, dNuclei)
	if got.Status != EdgeValid {
		t.Fatalf("expected EdgeValid, got %q", got.Status)
	}
	// Two matched types (subdomains, urls).
	if len(got.Matched) < 2 {
		t.Fatalf("expected at least 2 matched types, got %v", got.Matched)
	}
}

func TestValidateNode_MultipleParentsSatisfyDifferentInputs(t *testing.T) {
	// A hypothetical tool that requires BOTH subdomains and urls.
	target := ToolDescriptor{
		Name: "combo",
		Inputs: []InputContract{
			{Type: "subdomains", Required: true},
			{Type: "urls", Required: true},
		},
		Outputs: []OutputContract{{Type: "vulnerabilities"}},
	}
	// subfinder alone leaves urls unmet.
	got := ValidateNode(target, []ToolDescriptor{dSubfinder})
	if got.Status != EdgeInvalid {
		t.Fatalf("with only subfinder, expected EdgeInvalid (urls unmet), got %q", got.Status)
	}

	// subfinder + httpx satisfies both (httpx produces urls).
	got = ValidateNode(target, []ToolDescriptor{dSubfinder, dHttpx})
	if got.Status != EdgeValid {
		t.Fatalf("with both parents, expected EdgeValid, got %q (unmet: %v)", got.Status, got.Unmet)
	}
}

func TestValidateNode_DomainIsImplicit(t *testing.T) {
	// subfinder requires "domain". With zero parents the workspace domain
	// is implicit, so the node is runnable.
	got := ValidateNode(dSubfinder, nil)
	if got.Status != EdgeValid {
		t.Fatalf("subfinder with no parents should be valid (domain is implicit), got %q (unmet: %v)",
			got.Status, got.Unmet)
	}
}

func TestValidateNode_RequiredNonDomainBlocksRoot(t *testing.T) {
	// sqlmap requires injection_point. Without a parent producing that,
	// it cannot run even though the workspace has a domain.
	got := ValidateNode(dSqlmap, nil)
	if got.Status != EdgeInvalid {
		t.Fatalf("sqlmap with no parents should be invalid, got %q", got.Status)
	}
	if len(got.Unmet) != 1 || got.Unmet[0] != "injection_point" {
		t.Fatalf("expected unmet=[injection_point], got %v", got.Unmet)
	}
}

func TestDescriptor_Helpers(t *testing.T) {
	if !dSubfinder.HasRequiredInput() {
		t.Fatal("subfinder declares a required input; HasRequiredInput should be true")
	}
	if c := dNuclei.AcceptsType("urls"); c == nil {
		t.Fatal("nuclei accepts urls")
	}
	if c := dNuclei.AcceptsType("injection_point"); c != nil {
		t.Fatal("nuclei does not accept injection_point")
	}
	if !dHttpx.ProducesType("urls") {
		t.Fatal("httpx produces urls")
	}
	if dHttpx.ProducesType("vulnerabilities") {
		t.Fatal("httpx does not produce vulnerabilities")
	}
}
