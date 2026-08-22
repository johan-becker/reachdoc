package netprobe

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
)

// recordingDoer is a minimal HTTPDoer for the tests in this package. The
// package under test cannot import internal/netprobe/fake, because that package
// imports this one, so the fakes needed here are local.
type recordingDoer struct {
	responses map[string]*http.Response
	errs      map[string]error

	urls        []string
	lastRequest *http.Request
}

func (d *recordingDoer) Do(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	d.urls = append(d.urls, url)
	d.lastRequest = req
	if err, ok := d.errs[url]; ok {
		return nil, err
	}
	if resp, ok := d.responses[url]; ok {
		resp.Request = req
		return resp, nil
	}
	return nil, fmt.Errorf("no response registered for %s", url)
}

func nopBody(s string) io.ReadCloser { return io.NopCloser(bytes.NewBufferString(s)) }
