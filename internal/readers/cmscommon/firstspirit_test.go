package cmscommon_test

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/firstspirit"
)

const (
	fsJar  = "server/lib-isolated/fs-isolated-server"
	fsCore = fsJar + "-5.2.261119.jar"
	fsFile = "data/modules/BAIT.fsm"
	fsXML  = "<module><name>Formcentric</name><version>1.2.3</version><vendor>BAIT</vendor></module>"
)

func packed(t *testing.T, name, data string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestFirstSpirit(t *testing.T) {
	jar := packed(t, "META-INF/MANIFEST.MF", "Implementation-Version: BAIT")
	data := tree{
		fsCore: jar, fsFile: packed(t, legacyDescriptor, fsXML),
		"data/modules/second.fsm": packed(t, legacyDescriptor, strings.Replace(fsXML, "Formcentric", "BAIT", 1)),
	}
	for _, file := range []string{"conf/fs-server.conf", "conf/fs-database.conf", "conf/fs-license.conf", "conf/fs-oidc.conf",
		"conf/modules/one.fsm", "log/one.fsm", "data/projects/one.fsm", "fs5root/one.fsm", "data/modules/file.txt",
		"server/lib-isolated/fs-install-3.1.jar", "server/lib-isolated/wrapper-4.1.jar"} {
		data[file] = "BAIT"
	}
	v := &fixture{t: t, spec: firstspirit.Slot(), files: data}
	var previous string
	for _, hidden := range []bool{false, true} {
		got := v.run(hidden)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Version != "5.2.261119" {
			t.Fatal("server", got.Status)
		}
		ext := got.Components[0].Components
		if len(ext) != 2 || ext[0].Name != "Formcentric" || ext[0].Version != "1.2.3" ||
			len(ext[1].Name) != 64 || ext[1].Name == previous || ext[1].Name != v.run(hidden).Components[0].Components[1].Name {
			t.Fatal("module identity")
		}
		previous = ext[1].Name
	}
	v.closeError = fsCore
	if got := v.run(false); got.Status == "read" || len(got.Components) != 0 {
		t.Fatal("server close")
	}
	v.closeError = fsFile
	if got := v.run(false); got.Status == "read" || len(got.Components[0].Components) != 1 {
		t.Fatal("module close")
	}
}

func TestFirstSpiritServer(t *testing.T) {
	spec := firstspirit.Slot()
	jar := packed(t, "META-INF/MANIFEST.MF", "Implementation-Version: 2026.1")
	mod := packed(t, legacyDescriptor, fsXML)
	for _, data := range []tree{{}, {fsFile: mod}, {"server/lib-isolated/wrapper-3.0.jar": jar}} {
		if got := run(t, spec, data); got.Status != "absent" {
			t.Fatal("false detection")
		}
	}
	for _, name := range []string{fsJar + ".jar", fsJar + "-BAIT.jar", fsJar + "-5.2.1.jar"} {
		got := run(t, spec, tree{name: jar, fsFile: mod})
		if got.Status != "partial" || len(got.Components) != 1 || got.Components[0].Version != "" {
			t.Fatal("unknown release")
		}
	}
	if got := run(t, spec, tree{fsJar + "-2026.11.jar": jar, fsFile: mod}); got.Status != "read" || got.Components[0].Version != "2026.11" {
		t.Fatal("release")
	}
	for _, data := range []tree{{fsCore: jar, fsJar + ".jar": jar}, {fsCore: "invalid"}, {fsCore: jar[:len(jar)-1]}} {
		if got := run(t, spec, data); got.Status != "partial" || len(got.Components) != 0 {
			t.Fatal("invalid or ambiguous server")
		}
	}
	if got := run(t, spec, tree{fsCore: jar}); got.Status != "partial" {
		t.Fatal("modules missing")
	}
}

func TestFirstSpiritDescriptor(t *testing.T) {
	jar := packed(t, "server.class", "data")
	for _, xml := range []string{"", fsXML[:len(fsXML)-1], strings.Repeat("x", 65537), "<!DOCTYPE module>" + fsXML,
		strings.Replace(fsXML, "1.2.3", "BAIT", 1), strings.Replace(fsXML, "1.2.3", "1.", 1),
		strings.Replace(fsXML, "</name>", "</name><name>Other</name>", 1), strings.Replace(fsXML, "Formcentric", "&BAIT;", 1),
		"<module><info><name>Formcentric</name></info></module>", "<module>" + strings.Repeat("<deep>", 33)} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: packed(t, legacyDescriptor, xml)})
		if got.Status != "partial" && got.Status != "truncated" {
			t.Fatal("missing gap")
		}
	}
}
