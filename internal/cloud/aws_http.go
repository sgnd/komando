package cloud

import (
	"net/http"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"

	"github.com/sgnd/komando/internal/transport"
)

// awsHTTPClient is the HTTP client of komando's AWS clients: tr (nil: the
// SDK's own default transport, with komando's proxy rule) under
// transport.Client, so no redirect leaves https, with the SDK's own rule
// on top: only 307 and 308 are followed (they keep the method), and the
// session token is not sent on to another host.
func awsHTTPClient(tr *http.Transport) *http.Client {
	if tr == nil {
		tr = awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) { tr.Proxy = transport.Proxy() }).GetTransport()
	}
	c := transport.Client(tr, 0)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Response == nil || req.Response.StatusCode != http.StatusTemporaryRedirect && req.Response.StatusCode != http.StatusPermanentRedirect {
			return http.ErrUseLastResponse
		}
		if len(via) > 0 && via[len(via)-1].URL.Host != req.URL.Host {
			req.Header.Del("X-Amz-Security-Token")
		}
		return transport.KeepHTTPS(req, via)
	}
	return c
}

// withContainerClient gives the container credentials (ECS, EKS Pod
// Identity: AWS_CONTAINER_CREDENTIALS_FULL_URI and its token) komando's
// client: the SDK builds its own one for them otherwise, which follows a
// 307 or 308 whatever the scheme, the token with it.
func withContainerClient() func(*config.LoadOptions) error {
	return config.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = awsHTTPClient(nil) })
}
