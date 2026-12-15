package meshbox

// Features reports which sing-box-lx capabilities were compiled into this
// meshbox binary via Go build tags.
type Features struct {
	UTLS      bool
	QUIC      bool
	XHTTP     bool
	WireGuard bool
	AWG       bool
	GVisor    bool
	Chain     bool
}

// CompiledFeatures returns the feature flags enabled at compile time.
func CompiledFeatures() Features {
	return Features{
		UTLS:      featureUTLS,
		QUIC:      featureQUIC,
		XHTTP:     featureXHTTP,
		WireGuard: featureWireGuard,
		AWG:       featureAWG,
		GVisor:    featureGVisor,
		Chain:     featureChain,
	}
}
