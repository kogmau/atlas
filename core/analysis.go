package core

// Analysis is the LLM advisor's structured output (ARCHITECTURE §6). It is
// strictly ADVISORY: a typed Go layer requested it under a JSON schema and
// validated the response before it landed here. The model never received a
// shell or an action gate and never touched the target — it only grouped and
// described facts ATLAS had already observed.
type Analysis struct {
	Summary  string    `json:"summary"`
	Clusters []Cluster `json:"clusters,omitempty"`
	Model    string    `json:"model,omitempty"`
}

// Cluster is a functional grouping of endpoints proposed by the advisor.
type Cluster struct {
	Name      string   `json:"name"`
	Purpose   string   `json:"purpose,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
}
