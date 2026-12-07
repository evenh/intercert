package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

// TestClientConfigCertificates makes sure that the outputs and the hooks come from the
// configuration file, and that a typo in a hook is an error.
func TestClientConfigCertificates(t *testing.T) { //nolint:paralleltest // viper is global.
	const file = `
client:
  certificates:
    - name: www.example.com
      outputs:
        - type: pem
          cert: /etc/tls/www.crt
          key: /etc/tls/www.key
          mode: "0640"
      hooks:
        - command: ["systemctl", "reload", "nginx"]
          timeout: 30s
`
	viper.SetConfigType("yaml")
	t.Cleanup(viper.Reset)
	if err := viper.ReadConfig(strings.NewReader(file)); err != nil {
		t.Fatal(err)
	}
	c, err := clientConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Certificates) != 1 {
		t.Fatalf("certificates = %+v", c.Certificates)
	}
	cert := c.Certificates[0]
	if cert.Name != "www.example.com" || cert.Outputs[0]["type"] != "pem" || cert.Outputs[0]["mode"] != "0640" ||
		cert.Hooks[0].Timeout != 30*time.Second || cert.Hooks[0].Command[2] != "nginx" {
		t.Fatalf("certificate = %+v", cert)
	}

	if err = viper.ReadConfig(strings.NewReader(strings.Replace(file, "timeout:", "timout:", 1))); err != nil {
		t.Fatal(err)
	}
	if _, err = clientConfig(); err == nil {
		t.Fatal("clientConfig accepted an unknown hook field")
	}
}
