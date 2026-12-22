"""Verify the manifest evidence against original Maven Central releases."""
import hashlib
import io
import shutil
import subprocess
import zipfile

PAIRS = [
    ("org.springframework", "6.2.1 6.2.2",
     "spring-aop spring-beans spring-context spring-core spring-expression spring-jcl spring-web spring-webmvc"),
    ("org.springframework.boot", "3.4.1 3.4.2",
     "spring-boot spring-boot-autoconfigure spring-boot-jarmode-tools"),
    ("org.apache.tomcat.embed", "10.1.34 10.1.35",
     "tomcat-embed-core tomcat-embed-el tomcat-embed-websocket"),
    ("io.micrometer", "1.14.2 1.14.3", "micrometer-commons micrometer-observation"),
    ("org.reactivestreams", "1.0.3 1.0.4", "reactive-streams"),
]


def check(group, artifact, version):
    if shutil.disk_usage(".").free < 8 << 30:
        raise SystemExit(8)
    name = f"{artifact}-{version}.jar"
    url = f'https://repo.maven.apache.org/maven2/{group.replace(".", "/")}/{artifact}/{version}/{name}'
    raw = subprocess.check_output(["curl", "-fsS", "--max-time", "40", "--max-filesize", "16777216", url])
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        manifest = archive.read("META-INF/MANIFEST.MF").decode().replace("\r\n", "\n").replace("\n ", "")
        fields = dict(line.split(": ", 1) for line in manifest.split("\n\n")[0].splitlines() if ": " in line)
        print("CENTRAL", name, hashlib.sha256(raw).hexdigest(),
              {k: v for k, v in fields.items() if k in (
                  "Implementation-Title", "Implementation-Version", "Bundle-SymbolicName",
                  "Bundle-Version", "Automatic-Module-Name", "Specification-Title", "Specification-Version")})
        if any(p.startswith("META-INF/maven/") and p.endswith("/pom.properties") for p in archive.namelist()):
            print("HAS_POM", name)


for group, versions, artifacts in PAIRS:
    for artifact in artifacts.split():
        for version in versions.split():
            check(group, artifact, version)
