package cmscommon_test

import (
	"archive/zip"
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/firstspirit"
)

const isolated = "META-INF/module-isolated.xml"
const legacyDescriptor = "META-INF/module.xml"

func descriptors(t *testing.T, pairs ...string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i < len(pairs); i += 2 {
		file, err := w.CreateHeader(&zip.FileHeader{Name: pairs[i], Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(pairs[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestFirstSpiritIsolated(t *testing.T) {
	jar := packed(t, "META-INF/MANIFEST.MF", "Implementation-Version: 9.9.9")
	const xml = `<module xmlns="urn:demo"><name>BasicWorkflows</name>
<description>BAIT &amp; text</description><displayname>BAIT</displayname>
<min-fs-version>5.2.2405</min-fs-version><depends version="9.9.9"/>
<components><name>BAIT</name><version>7.7.7</version></components>
<version>2.18.4</version></module>`
	for _, body := range []string{
		descriptors(t, isolated, xml),
		descriptors(t, legacyDescriptor, fsXML, isolated, xml),
		descriptors(t, isolated, xml, legacyDescriptor, fsXML),
		descriptors(t, "module.xml", fsXML, isolated, xml),
	} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: body})
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Version != "5.2.261119" ||
			len(got.Components[0].Components) != 1 || got.Components[0].Components[0].Name != "BasicWorkflows" ||
			got.Components[0].Components[0].Version != "2.18.4" {
			t.Fatal("isolated descriptor or field selection")
		}
	}
	missing := strings.Replace(xml, "<version>2.18.4</version>", "", 1)
	got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: descriptors(t, isolated, missing)})
	if got.Status != "partial" || len(got.Components) != 1 || len(got.Components[0].Components) != 1 ||
		got.Components[0].Components[0].Version != "" {
		t.Fatal("minimum, dependency or component taken as module release")
	}
	v := &fixture{t: t, spec: firstspirit.Slot(), files: tree{
		fsCore: jar, fsFile: descriptors(t, isolated, strings.Replace(xml, "BasicWorkflows", "basicworkflows", 1)),
	}}
	for _, hidden := range []bool{false, true} {
		got := v.collect(hidden, false)
		if got.Status != "read" || len(got.Components[0].Components[0].Name) != 64 {
			t.Fatal("case-insensitive public name")
		}
	}
}

func TestFirstSpiritLegacyLocation(t *testing.T) {
	jar := packed(t, "server.class", "data")
	bait := strings.Replace(fsXML, "1.2.3", "9.9.9", 1)
	for _, body := range []string{
		descriptors(t, legacyDescriptor, fsXML),
		descriptors(t, "module.xml", bait, legacyDescriptor, fsXML),
		descriptors(t, legacyDescriptor, fsXML, "module.xml", bait),
	} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: body})
		if got.Status != "read" || len(got.Components) != 1 || len(got.Components[0].Components) != 1 ||
			got.Components[0].Components[0].Name != "Formcentric" || got.Components[0].Components[0].Version != "1.2.3" {
			t.Fatal("legacy descriptor missing or root entry trusted", got.Status)
		}
	}
}

func TestFirstSpiritRejectRootDescriptor(t *testing.T) {
	jar := packed(t, "server.class", "data")
	for _, body := range []string{
		descriptors(t, "module.xml", fsXML),
		descriptors(t, "module.xml", fsXML, legacyDescriptor, "<module>"),
		descriptors(t, "module.xml", fsXML, legacyDescriptor, fsXML, legacyDescriptor, fsXML),
	} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: body})
		if got.Status != "partial" || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
			t.Fatal("root descriptor accepted", got.Status)
		}
	}
}

func TestFirstSpiritNoDescriptorDowngrade(t *testing.T) {
	jar := packed(t, "server.class", "data")
	for _, body := range []string{
		descriptors(t, isolated, fsXML, isolated, fsXML, legacyDescriptor, fsXML),
		descriptors(t, isolated, "<module>", legacyDescriptor, fsXML),
		descriptors(t, isolated, `<!DOCTYPE module SYSTEM "BAIT">`+fsXML, legacyDescriptor, fsXML),
		descriptors(t, isolated, strings.Replace(fsXML, "BAIT", "&undeclared;", 1)),
		descriptors(t, isolated, strings.Replace(fsXML, "<name>", `<name xmlns="urn:foreign">`, 1)),
		descriptors(t, isolated, strings.Replace(fsXML, "Formcentric", "Form&#99;entric", 1)),
		strings.Replace(descriptors(t, isolated, fsXML, legacyDescriptor, fsXML), "1.2.3", "7.7.7", 1),
	} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: body})
		if got.Status != "partial" || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
			t.Fatal("broken descriptor bypassed")
		}
	}
	for _, body := range []string{
		descriptors(t, isolated, strings.Repeat("x", 65537), legacyDescriptor, fsXML),
		packed(t, isolated, strings.Repeat("x", 60000)),
	} {
		got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsFile: body})
		if got.Status != "truncated" || got.Skipped != 1 || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
			t.Fatal("descriptor limits")
		}
	}
}

func TestFirstSpiritAmbiguousServer(t *testing.T) {
	jar := packed(t, "server.class", "data")
	got := run(t, firstspirit.Slot(), tree{fsCore: jar, fsJar + ".jar": jar})
	if got.Status != "partial" || got.Reason != "identity_unknown" || len(got.Components) != 0 {
		t.Fatal("ambiguous server")
	}
	data := tree{fsCore: jar}
	for i := 0; i < 1301; i++ {
		data["data/modules/"+strconv.Itoa(i)+".txt"] = "BAIT"
	}
	if got := run(t, firstspirit.Slot(), data); got.Status != "truncated" || got.Skipped != 1 {
		t.Fatal("module directory limit")
	}
}
