package cloud

import (
	"net"
	"net/http"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"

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

// The SDK's timeouts for the instance metadata service (feature/ec2/imds):
// off EC2 the address is not there, and a person without AWS keys must not
// wait on it. The SDK sets them only on a client of its own type; its own
// limit of 5 s per metadata call holds either way.
const (
	imdsDialTimeout   = 250 * time.Millisecond
	imdsHeaderTimeout = 500 * time.Millisecond
)

// withIMDSClient gives the instance metadata credentials komando's client
// with the SDK's short metadata timeouts.
func withIMDSClient() func(*config.LoadOptions) error {
	hc := imdsHTTPClient()
	return config.WithEC2RoleCredentialOptions(func(o *ec2rolecreds.Options) {
		o.Client = imds.New(imds.Options{HTTPClient: hc})
	})
}

// imdsHTTPClient is komando's AWS client with the metadata timeouts.
func imdsHTTPClient() *http.Client {
	tr := awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) { tr.Proxy = transport.Proxy() }).GetTransport()
	tr.DialContext = (&net.Dialer{Timeout: imdsDialTimeout, KeepAlive: 30 * time.Second}).DialContext
	tr.ResponseHeaderTimeout = imdsHeaderTimeout
	return awsHTTPClient(tr)
}

// withContainerClient gives the container credentials (ECS, EKS Pod
// Identity: AWS_CONTAINER_CREDENTIALS_FULL_URI and its token) komando's
// client: the SDK builds its own one for them otherwise, which follows a
// 307 or 308 whatever the scheme, the token with it.
func withContainerClient() func(*config.LoadOptions) error {
	return config.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = awsHTTPClient(nil) })
}
