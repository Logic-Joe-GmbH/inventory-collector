package cms

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vector(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cms-extensions", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

// The class of Update URI, against the vector of the seam with the platform.
func TestUpdateURIClassAsTheVectorSays(t *testing.T) {
	var cases struct {
		Cases []struct {
			Value string  `json:"value"`
			Class *string `json:"class"`
		} `json:"cases"`
	}
	vector(t, "update-uri.json", &cases)
	if len(cases.Cases) < 10 {
		t.Fatalf("only %d cases", len(cases.Cases))
	}
	for _, c := range cases.Cases {
		want := ""
		if c.Class != nil {
			want = *c.Class
		}
		if got := ClassifyUpdateURI(c.Value); got != want {
			t.Errorf("%q: %q, want %q", c.Value, got, want)
		}
	}
}

// The header of a plugin folder, against the vector of the seam with the platform.
func TestTheHeaderOfAPluginFolderAsTheVectorSays(t *testing.T) {
	var cases struct {
		Cases []struct {
			Name   string `json:"name"`
			Folder string `json:"folder"`
			More   bool   `json:"moreFilesUnread"`
			Files  []struct {
				Name      string  `json:"name"`
				Version   *string `json:"version"`
				UpdateURI *string `json:"updateUri"`
			} `json:"files"`
			Expect struct {
				Header    bool    `json:"header"`
				Version   *string `json:"version"`
				UpdateURI *string `json:"updateUri"`
				File      *string `json:"file"`
			} `json:"expect"`
		} `json:"cases"`
	}
	vector(t, "header-file.json", &cases)
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	for _, c := range cases.Cases {
		var headers []FileHeader
		for _, file := range c.Files {
			headers = append(headers, FileHeader{Name: file.Name, Version: text(file.Version), UpdateURI: text(file.UpdateURI)})
		}
		header, version, updateURI, file := FolderHeader(c.Folder, headers, c.More)
		if header != c.Expect.Header || version != text(c.Expect.Version) || updateURI != text(c.Expect.UpdateURI) || file != text(c.Expect.File) {
			t.Errorf("%s: %v %q %q %q, want %v %q %q %q", c.Name, header, version, updateURI, file,
				c.Expect.Header, text(c.Expect.Version), text(c.Expect.UpdateURI), text(c.Expect.File))
		}
	}
}

// Headers are read as WordPress reads them: the first 8 KiB, the first line that names the
// header, with "<?php" and comment signs before it, the value up to the end of the comment.
func TestHeadersAreReadAsWordPressReadsThem(t *testing.T) {
	data := []byte("<?php /**\r\n * plugin name: Forms *\n\t# Version: 2.0.1 */\n * Version: 9.9\n * Update URI: https://wordpress.org/plugins/forms/ ?> trailing\n */")
	values := Headers(data, "Plugin Name", "Version", "Update URI", "Author")
	if values["Plugin Name"] != "Forms *" || values["Version"] != "2.0.1" || values["Update URI"] != "https://wordpress.org/plugins/forms/" {
		t.Errorf("values: %q", values)
	}
	if _, ok := values["Author"]; ok {
		t.Error("a header that is not there")
	}
	// Beyond 8 KiB nothing is read.
	late := append([]byte(strings.Repeat("x", MaxHeaderBytes)), []byte("\nVersion: 1.0\n")...)
	if values := Headers(late, "Version"); values["Version"] != "" {
		t.Errorf("read beyond the bound: %q", values)
	}
	// A name glued to more text is another header.
	if values := Headers([]byte("Plugin Names: x\nVersions: 1.0\n"), "Plugin Name", "Version"); len(values) != 0 {
		t.Errorf("values: %q", values)
	}
}

// What the run reads from the discovery is refused as a whole when it does not have its form.
func TestTheFileOfExtensionsIsReadStrictly(t *testing.T) {
	good := `{"version":1,"installations":[{"cms":"wordpress","status":"read","core":{"version":"7.2"},"extensions":[` +
		`{"kind":"plugin","place":"plugins","name":"akismet","form":"folder","header":true,"version":"5.3","update_uri":"wordpress.org"},` +
		`{"kind":"plugin","place":"mu-plugins","name":"loader.php","form":"file","header":false}]},` +
		`{"cms":"shopware","status":"truncated","skipped":1,"extensions":[{"kind":"app","place":"apps","name":"Connector","header":true,"version":"1.2.0"},` +
		`{"kind":"plugin","place":"custom-plugins","name":"SwagPayPal","header":true,"composer_name":"swag/paypal"}]}]}`
	if _, err := Decode([]byte(good)); err != nil {
		t.Fatalf("a valid file: %v", err)
	}
	for name, change := range map[string][2]string{
		"another version":            {`"version":1,`, `"version":2,`},
		"an unknown member":          {`"status":"read"`, `"status":"read","path":"/var/www"`},
		"an unknown status":          {`"status":"read"`, `"status":"fine"`},
		"a name outside the form":    {`"name":"akismet"`, `"name":"../etc"`},
		"a version outside the form": {`"version":"5.3"`, `"version":"5.3; rm"`},
		"a kind at the wrong place":  {`"kind":"app","place":"apps"`, `"kind":"plugin","place":"apps"`},
		"a form at a theme":          {`"kind":"app","place":"apps","name":"Connector"`, `"kind":"app","place":"apps","name":"Connector","form":"folder"`},
		"a class of Update URI":      {`"update_uri":"wordpress.org"`, `"update_uri":"https://evil.example"`},
		"a file without .php":        {`"name":"loader.php"`, `"name":"loader"`},
		"a Composer name outside":    {`"composer_name":"swag/paypal"`, `"composer_name":"Swag PayPal"`},
		"two of one name":            {`"name":"Connector"`, `"name":"SwagPayPal","kind":"plugin","place":"custom-plugins"`},
		"a reason with a path":       {`"status":"truncated"`, `"status":"partial","reasons":["/var/www"]`},
	} {
		if !strings.Contains(good, change[0]) {
			t.Fatalf("%s: %s not in the file", name, change[0])
		}
		bad := strings.Replace(good, change[0], change[1], 1)
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
