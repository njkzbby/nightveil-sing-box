package option

type NightveilOutboundOptions struct {
	DialerOptions
	ServerOptions
	ServerPublicKey string `json:"server_public_key"`
	UserPrivateKey  string `json:"user_private_key,omitempty"`
	ShortID         string `json:"short_id"`
	PathPrefix      string `json:"path_prefix,omitempty"`
	UploadPath      string `json:"upload_path,omitempty"`
	DownloadPath    string `json:"download_path,omitempty"`
	SessionKeyName  string `json:"session_key_name,omitempty"`
	MaxChunkSize    int    `json:"max_chunk_size,omitempty"`
	TLSFingerprint  string `json:"tls_fingerprint,omitempty"`
	SNI             string `json:"sni,omitempty"`
	SkipVerify      bool   `json:"skip_verify,omitempty"`
}
