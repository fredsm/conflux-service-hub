package flux

// Library returns the roadmap catalog. Availability is deliberately false
// until a tested implementation is registered.
func Library() []Capability {
	return []Capability{
		{"http-proxy", "HTTP Proxy", "Networking", false},
		{TCPProxyType, "TCP Proxy", "Networking", false},
		{UDPProxyType, "UDP Relay", "Networking", false},
  {HTTPForwardProxyType, "HTTP Forward Proxy", "Networking", false},
		{"transparent-proxy", "Transparent Proxy", "Networking", false},
		{"api-relay", "API Relay", "API Services", false},
		{"direct-handler", "Direct Handler", "API Services", false},
		{"cdn", "Content Delivery", "Content", false},
		{"cache", "Cache", "Content", false},
		{FileServiceType, "HTTPS File Service", "File Transfer", false},
		{"sftp", "SFTP", "File Transfer", false},
		{"ftp", "FTP / FTPS", "File Transfer", false},
		{"webdav", "WebDAV", "File Transfer", false},
		{"transform", "Request / Response Mapping", "Processing", false},
		{"crypto", "Payload Cryptography", "Security", false},
		{"tls", "TLS / mTLS", "Security", false},
		{"software", "Software Management", "Software", false},
		{"mqtt", "MQTT", "Integration", false},
	}
}
