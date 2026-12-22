"""Development probe. Build three samples, inspect dependency metadata only."""
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

MODULE_ROOT = Path(__file__).resolve().parents[4]
IMAGE = "maven:3-eclipse-temurin-21"
BOOT = """<parent><groupId>org.springframework.boot</groupId>
<artifactId>spring-boot-starter-parent</artifactId><version>3.4.1</version></parent>"""
APP = """package example;
@org.springframework.boot.autoconfigure.SpringBootApplication
public class App {
  public static void main(String[] args) {
    org.springframework.boot.SpringApplication.run(App.class, args);
  }
}"""
REST = """package example;
@jakarta.ws.rs.Path("/sample")
public class Sample {
  @jakarta.ws.rs.GET public String page() { return "sample"; }
}"""
PROJECTS = {
    "boot": (BOOT, "jar", "App.java", APP, """
<dependencies>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
</dependencies>
<build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build>"""),
    "quarkus": ("", "jar", "Sample.java", REST, """
<dependencyManagement><dependencies><dependency><groupId>io.quarkus.platform</groupId>
<artifactId>quarkus-bom</artifactId><version>3.17.6</version><type>pom</type><scope>import</scope>
</dependency></dependencies></dependencyManagement>
<dependencies><dependency><groupId>io.quarkus</groupId><artifactId>quarkus-rest</artifactId></dependency></dependencies>
<build><plugins><plugin><groupId>io.quarkus</groupId><artifactId>quarkus-maven-plugin</artifactId>
<version>3.17.6</version><extensions>true</extensions>
<executions><execution><goals><goal>build</goal></goals></execution></executions>
</plugin></plugins></build>"""),
    "tomcat": ("", "war", None, None, """
<dependencies>
<dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId><version>6.2.1</version></dependency>
<dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
</dependencies>
<build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-war-plugin</artifactId>
<version>3.4.0</version></plugin></plugins></build>"""),
}


def space():
    free = shutil.disk_usage(MODULE_ROOT).free
    print("available", free, flush=True)
    if free < 8 << 30:
        raise SystemExit(8)


def inspect(label, jars):
    count = 0
    missing = 0
    for name, raw in jars:
        count += 1
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            if any(p.endswith("/pom.properties") and p.startswith("META-INF/maven/") for p in z.namelist()):
                continue
            missing += 1
            print("NO_POM", label, name, hashlib.sha256(raw).hexdigest())
    print("SAMPLE", label, count, missing)


def run():
    space()
    cache = MODULE_ROOT / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache.resolve()) as directory:
        root = Path(directory)
        for name, (parent, kind, src, code, deps) in PROJECTS.items():
            srcdir = root / name / "src/main/java/example"
            srcdir.mkdir(parents=True)
            if src:
                (srcdir / src).write_text(code)
            else:
                web = root / name / "src/main/webapp"
                (web / "WEB-INF").mkdir(parents=True)
                (web / "WEB-INF/web.xml").write_text('<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0"/>')
                (web / "index.jsp").write_text("<html><body>sample</body></html>")
            (root / name / "pom.xml").write_text(f"""<project><modelVersion>4.0.0</modelVersion>{parent}
<groupId>com.qzmarkcorp</groupId><artifactId>{name}</artifactId><version>1.0.0</version>
<packaging>{kind}</packaging><properties><maven.compiler.release>21</maven.compiler.release>
<maven.compiler.source>21</maven.compiler.source><maven.compiler.target>21</maven.compiler.target>
</properties>{deps}</project>""")
        exists = subprocess.run(["docker", "image", "inspect", IMAGE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        try:
            if not exists:
                subprocess.run(["docker", "pull", IMAGE], check=True)
            for name in PROJECTS:
                space()
                subprocess.run(["docker", "run", "--rm", "--memory=1536m", "--cpus=2",
                                "-v", f"{root}:/samples", "-w", "/samples/" + name, IMAGE,
                                "mvn", "-B", "-q", "-Dmaven.repo.local=/samples/m2", "-DskipTests", "package"], check=True)
                target = root / name / "target"
                if name == "quarkus":
                    inspect(name, ((p.name, p.read_bytes()) for p in sorted((target / "quarkus-app/lib").rglob("*.jar"))))
                else:
                    app = target / (name + "-1.0.0." + PROJECTS[name][1])
                    shutil.copyfile(app, cache / ("j2-" + name + app.suffix))
                    with zipfile.ZipFile(app) as z:
                        inspect(name, ((p.split("/")[-1], z.read(p)) for p in z.namelist() if p.endswith(".jar")))
        finally:
            if not exists:
                subprocess.run(["docker", "image", "rm", IMAGE], check=True)


if __name__ == "__main__":
    run()
