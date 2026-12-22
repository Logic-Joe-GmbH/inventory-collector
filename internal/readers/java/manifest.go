package java

import "strings"

// Use only the main section. A second form of a field (including a case
// variation) is ambiguous. Continuations belong to the preceding value.
func mainAttributes(data []byte) map[string]string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text, _, _ = strings.Cut(text, "\n\n")
	text = strings.ReplaceAll(text, "\n ", "")
	fields := map[string]string{}
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		switch k {
		case "implementation-title", "implementation-version", "automatic-module-name",
			"bundle-symbolicname", "bundle-version", "main-class", "start-class", "class-path":
			if _, duplicate := fields[k]; duplicate {
				return nil
			}
			fields[k] = v
		}
	}
	return fields
}

func manifest(filename string, data []byte) (string, string, string) {
	fields := mainAttributes(data)
	title, ver := fields["implementation-title"], fields["implementation-version"]
	if fields["main-class"] == "" && fields["start-class"] == "" && fields["class-path"] == "" {
		if group, artifact, release := library(filename, fields); group != "" {
			return artifact, group, release
		}
	}
	return title, "", ver
}

// Only coordinates checked against two original releases in testdata/central.py.
// Even a known name needs both the exact filename and matching manifest
// evidence. An ambiguous title (Apache Tomcat) requires a unique bundle ID.
func library(filename string, fields map[string]string) (string, string, string) {
	ver := fields["implementation-version"]
	if ver == "" {
		ver = fields["bundle-version"]
	}
	if !version.MatchString(ver) || fields["bundle-version"] != "" && fields["bundle-version"] != ver {
		return "", "", ""
	}
	artifact, ok := strings.CutSuffix(filename, "-"+ver+".jar")
	if !ok {
		return "", "", ""
	}
	var group, title, module, symbol string
	switch artifact {
	case "spring-aop", "spring-beans", "spring-context", "spring-core", "spring-expression", "spring-jcl", "spring-web", "spring-webmvc":
		group, title = "org.springframework", artifact
		module = strings.ReplaceAll(artifact, "-", ".")
	case "spring-boot", "spring-boot-autoconfigure", "spring-boot-jarmode-tools":
		group = "org.springframework.boot"
		module = strings.ReplaceAll(artifact, "-", ".")
		switch artifact {
		case "spring-boot":
			title = "Spring Boot"
		case "spring-boot-autoconfigure":
			title = "Spring Boot AutoConfigure"
		case "spring-boot-jarmode-tools":
			title = "Spring Boot Jarmode Tools"
		}
	case "tomcat-embed-core", "tomcat-embed-el", "tomcat-embed-websocket":
		group, title = "org.apache.tomcat.embed", "Apache Tomcat"
		symbol = "org.apache." + artifact
		if artifact == "tomcat-embed-el" {
			symbol = "org.apache.tomcat-embed-jasper-el"
		}
	case "reactive-streams":
		group, module = "org.reactivestreams", "org.reactivestreams"
		// 1.0.3 used a qualified symbol, 1.0.4 the bare artifact.
		symbol = artifact
		if fields["bundle-symbolicname"] == "org.reactivestreams.reactive-streams" {
			symbol = fields["bundle-symbolicname"]
		}
	case "micrometer-commons", "micrometer-observation":
		group, symbol = "io.micrometer", artifact
		module = strings.ReplaceAll(artifact, "-", ".")
		title = group + "#" + artifact + ";" + ver
	default:
		return "", "", ""
	}
	gotTitle, gotModule, gotSymbol := fields["implementation-title"], fields["automatic-module-name"], fields["bundle-symbolicname"]
	if gotTitle != "" && gotTitle != title || gotModule != "" && gotModule != module || gotSymbol != "" && gotSymbol != symbol {
		return "", "", ""
	}
	if gotModule == "" && gotSymbol == "" && (gotTitle == "" || title == "Apache Tomcat") {
		return "", "", ""
	}
	return group, artifact, ver
}
