# Source-code review (SAST)

Configuration review answers "how is this server launched and what is it allowed
to do". It does not answer "what does the handler do with a tool argument".
Most real vulnerabilities in an MCP server sit in that second question:

- A tool takes a `command` parameter and hands it to a shell.
- A tool takes a `url` parameter and fetches it.
- A tool takes a `path` parameter and opens it.

The agent that calls these tools is not a trusted caller. It can be steered by
prompt injection from a webpage, an email or another tool's output. An argument
that looks like user input is therefore attacker input, and passing it to a
shell, a request or a file path is a server-side bug even when "the agent is
supposed to use this tool".

mcprism reads the implementation and traces tool arguments into dangerous
sinks. It needs no build, no installed dependencies and no network.

```sh
mcprism vet ./path/to/server      # a whole checkout
mcprism vet ./path/to/server.py   # one file
mcprism vet --repo https://github.com/owner/repo --ref main
```

`--repo` fetches a public GitHub source archive for static analysis. It does
not check out submodules, fetch dependencies or execute repository code. The
archive is size-bounded and extracted to a temporary directory that is removed
when the scan exits. Omit `--ref` to use the default branch. Since this option
downloads source, it is the one `vet` source mode that needs network access.
Reports identify the repository URL and selected ref instead of the temporary
download path, so shared JSON and HTML reports do not expose the scanner's
local username or temp-directory layout.

## Languages and frameworks

| Language | Entry points recognized |
|---|---|
| JavaScript / TypeScript | `McpServer.registerTool(...)` / `.tool(...)`, `Server.setRequestHandler(CallToolRequestSchema, ...)`, generic `.registerTool(...)` / `.tool(...)` registrations |
| Python | `FastMCP` `@mcp.tool()` (including multiline decorators and function signatures with nested annotations/defaults), low-level `call_tool` handler, and direct local function callbacks passed to `.tool(...)`, `.add_tool(...)` or `.register_tool(...)` |
| Go | mcp-go `server.AddTool(...)` / `mcp.AddTool(...)` inline callbacks, directly named handlers, method values, and simple local aliases or function literals assigned before registration; directory scans also resolve exported handlers from local packages in the scan tree |
| Rust | official `rmcp` SDK methods marked with `#[tool]` |
| Kotlin | Official Kotlin SDK `server.addTool(...) { request -> ... }` callbacks |
| Swift | Official Swift SDK `server.withMethodHandler(CallTool.self) { params in ... }` callbacks |
| Ruby | Classes inheriting from `MCP::Tool` with a conventional `call` method |
| PHP | Official PHP SDK methods marked with `#[McpTool]` |
| Java | Official Java SDK `.callHandler(...)` / `.toolCall(...)` lambda handlers; Spring AI `@McpTool` methods |
| C# | Official C# SDK methods marked `[McpServerTool]` inside `[McpServerToolType]` classes |

Files with the extensions `.js .jsx .ts .tsx .mts .cts .mjs .cjs`, `.py`, `.go`,
`.rs`, `.java`, `.cs`, `.kt`, `.kts`, `.swift`, `.rb` and `.php` are reviewed. Ruby
support is limited to conventional `MCP::Tool` classes with `call` methods;
it tracks instance helpers defined in the same class, propagating taint through
positional and keyword arguments (including Ruby 3 keyword shorthand) up to
eight calls and 64 distinct states per tool. Simple assignments and `#{...}` interpolation are tracked into process,
network and filesystem sinks, including common parenthesis-free calls such as
`system command`; backtick commands are checked as well. Dynamic
evaluation is reported as MCP804, and agent-controlled input passed to
`Marshal.load` / `Marshal.restore` or `YAML.unsafe_load` is reported as MCP805.
When method or state limits are reached, the scan reports a coverage warning.
It does not parse Ruby syntax, resolve dynamic dispatch, or follow helpers
across files.
PHP support recognizes official SDK `#[McpTool]` methods. Within a method it
tracks simple local assignments and interpolated variables to command, network,
filesystem, dynamic-include and unsafe-deserialization sinks. It follows direct,
unqualified calls to uniquely declared top-level functions in the same file,
propagating taint by positional arguments through at most eight calls and 64
distinct taint states per tool. Calls with named or unpacked arguments are not
followed. It excludes entry-point parameters typed as `RequestContext`; method
dispatch, dependency injection, general PHP syntax and cross-file helpers are
not resolved. PHP `use function` aliases and files with multiple namespace
declarations are not indexed for helper calls.

For example, an agent-controlled `$url` passed to `file_get_contents($url)` in
an `#[McpTool]` method is reported as MCP802, while tool input passed to
`exec(...)` is reported as MCP801. The PHP SDK's `RequestContext` parameter is
excluded from the tool-input sources.

Tool input passed through an unambiguous local function is also followed:

```php
final class ExampleTools
{
    #[McpTool]
    public function run(string $command): string
    {
        return runCommand($command);
    }
}

function runCommand(string $command): string
{
    return runCommandInner($command);
}

function runCommandInner(string $command): string
{
    exec($command); // MCP801
    return 'done';
}
```

If helper traversal reaches its depth, taint-state or function-index limit, the
analysis includes a coverage warning so the partial trace is visible.
Files named
`Dockerfile`, `Containerfile`, or their suffixed variants are checked for secret-like
`ARG` and `ENV` declarations (MCP808) and hardcoded credential values (MCP808 high).
Use BuildKit secret mounts for build-time secrets. Cargo projects are recognized through
`Cargo.toml`; Java projects through Maven or Gradle manifests; C# projects
through `.csproj` or `.sln` files; Swift projects through `Package.swift` or
their `.swift` source files. Build output such as `target/`, `build/`,
`bin/`, `obj/`, `.gradle/` and `out/` is skipped, as are dependency and
virtual-environment directories.

### Swift

Swift scanning recognizes direct tool-call closures registered through the
official SDK's `withMethodHandler(CallTool.self)` API. It follows simple local
`let` / `var` assignments from `params.arguments` into uniquely named,
same-file helper functions (up to eight calls deep) and, during directory
scans, into uniquely named internal or public top-level helpers in the same
Swift Package Manager target's `Sources/<target>` tree (bounded to 64 Swift
files and 16 MiB per project index). It then checks Foundation process,
network-request and filesystem APIs. It also reports hardcoded credentials. For
example, `URLSession.shared.data(from: URL(string: params.arguments?["url"]?.stringValue ?? "")!)`
is reported as MCP802. The scanner does not compile Swift or follow flows
through overloaded or non-top-level cross-file helper names, returned values or
complex interpolation; those patterns can be missed. Cross-file helpers are
not resolved when scanning one file. As with the other lightweight language
passes, a clean result is not proof that the handler is safe.

For Go, tool arguments are read through `req.RequireString`, `req.GetString` or
`req.Params.Arguments[...]`. Go has no `eval` and no standard-library
deserialization that runs code, so MCP804 and MCP805 are not emitted for Go;
the command, SSRF, path and secret rules (MCP801/802/803/806) are.

Go sink matching follows explicit package aliases for `os/exec`, `net/http`,
`net`, `os`, `io/ioutil`, `path/filepath` and `strings`. MCP802 checks both
HTTP request URLs and destinations passed to `net.Dial`, `net.DialTimeout` and
`net.Dialer.DialContext` when the dialer type is known. Dot imports and aliases
created through local variables are not resolved, except simple local function
values for process execution such as `run := exec.Command` and chains of those
assignments. When a local name is assigned different values in the analyzed
block, it is treated as ambiguous and is not followed.

When scanning a source tree with `go.mod`, Go analysis also follows calls to
exported free functions and methods on explicitly known imported types in
packages present in that tree. It uses the module path to map imports to local
directories, follows the argument through further helpers in those packages,
and reports the sink at its source file and line. Receiver types can come from
an explicit type declaration, a composite literal or a uniquely indexed local
package constructor. It does not download dependencies. This traversal is
limited to eight imported-package hops, 64 source files and 16 MiB per tool
entry. Opaque receivers, external modules, workspaces without a matching local
module, and packages outside the scanned tree are not resolved.

Within a handler or helper, a local map literal whose values do not depend on
tool input is treated as an allow-list when the input selects a value, such as
`approvedURLs[target]`. The exception is dropped if the map is reassigned,
updated by key, deleted from, aliased to another variable or itself depends on
tool input. Package-level maps are not summarized.

Python sink checks follow explicit import aliases for `os`, `subprocess`,
`requests`, `httpx`, `aiohttp`, `urllib`, `socket`, `pathlib`, `pickle`,
`marshal` and `yaml`. They follow both `import module as alias` and
`from module import function as alias` forms, plus simple local callable
assignments such as `run = subprocess.run` and chains of those assignments; reassignments and
dynamic callable expressions are not resolved. SSRF checks include `requests`
and `httpx` convenience methods, `aiohttp.request`, and direct
`requests.Session`, `httpx.Client` / `AsyncClient`, and `aiohttp.ClientSession`
receivers, including methods called inside their `with` blocks. Generic
`request(method, url)` and `stream(method, url)` calls are checked at the URL
argument. Process checks include `asyncio.create_subprocess_shell` and
`asyncio.create_subprocess_exec`; tool-controlled shell command strings are
reported as critical shell execution, while the exec form distinguishes a
tool-controlled executable from tool-controlled arguments. The low-level
`loop.subprocess_shell` and `loop.subprocess_exec` methods are checked when the
event loop comes from `asyncio.get_event_loop()` or
`asyncio.get_running_loop()`. Process checks also cover the standard-library
`os.exec*`, `os.spawn*`, and `os.posix_spawn*` families, distinguishing
tool-controlled executable paths from tool-controlled process arguments. On
Windows, `os.startfile` is also checked because a tool-controlled path can open
an executable or script through its file association; supplied launch arguments
are checked separately. A tool-controlled working directory is also reported
when the file path is not a clearly absolute Windows path, because relative
paths resolve against that directory.

JavaScript/TypeScript command and request checks follow named ES imports and
destructured CommonJS imports from `child_process`, `axios`, `http`, `https`,
`got`, `request`, `node-fetch`, `undici`, `net` and `tls`. MCP801 also checks
the built-in `Bun.spawn` and `Bun.spawnSync` APIs, and `Deno.Command` when its
`output()`, `outputSync()` or `spawn()` method is called. It distinguishes a
tool-controlled executable from tool-controlled process arguments. Statically
imported module objects are also recognized for the supported request
libraries. MCP802 checks `net.connect`, `net.createConnection` and `tls.connect`;
it follows the first two destination arguments and skips callback-shaped
second arguments.

Rust process and file sinks follow direct and grouped aliases of
`std::process::Command` and `std::fs::File` in explicit `use` declarations.
MCP802 also checks tool-controlled addresses passed to `std::net::TcpStream` or
`tokio::net::TcpStream` `connect` methods, including explicitly aliased imports.
During Cargo directory scans, Rust also follows explicit `use crate::...`,
`use self::...` and `use super::...` imports, plus direct `crate::...`,
`self::...` and `super::...` calls, to uniquely named free functions in the
same package. Direct path calls resolve by unique function name across the
indexed package; ambiguous names are skipped. Simple grouped imports and
aliases such as `use crate::helpers::{run, sanitize as clean};` are supported.
This traversal is limited to eight import hops, 64 source files and 16 MiB per
tool entry. It excludes `tests`, `examples`, `benches` and `src/bin` from the
shared helper index. Re-exports, external crates and trait-based dispatch are
not resolved.

## How taint is tracked

For every registered tool, the handler parameters are marked as controlled by
the agent. Python recognizes common decorator registrations and direct local
function references passed to `.tool(...)`, `.add_tool(...)` and
`.register_tool(...)`; it does not infer arbitrary registry wrappers, callable
objects or dynamically selected callbacks. Java analysis currently recognizes
direct argument reads in explicit Java SDK callback lambdas and checks nearby
process, URL, filesystem, script-evaluation, object-deserialization and
class-loading sinks. It also recognizes Spring AI `@McpTool` methods and treats
their non-context parameters as tool input. It follows uniquely named same-file
helper methods and cross-file methods when a receiver type is explicit and the
owner/method pair is unique, up to eight calls deep. Receiver types come from
typed parameters or declarations in the current method body; ambiguous methods
are skipped. It does not resolve other bean wiring, reflection, interface
dispatch, static imports or returned values. Cross-file indexing is bounded to
64 Java files and 16 MiB per scan. JavaScript/TypeScript, Python and Go analysis
follows simple local assignments and propagates taint through arguments passed
to unambiguous helper functions. JavaScript/TypeScript handler extraction
recognizes `McpServer.registerTool` and legacy `.tool` registrations, along
with low-level request handlers. It captures both block-bodied and concise
arrow callbacks, stable same-file handler functions passed by name, and
handlers reached through explicit module namespace imports. Imported handlers
are followed only when a unique local export can be resolved within the bounded
scan scope.
Helper tracking covers function declarations, block-bodied and concise
expression-bodied `const`/`let`/`var` arrow functions, and simple local aliases
to uniquely indexed helper functions. Reassigned or
ambiguous aliases are skipped. Go uses the standard
library parser to identify function boundaries and MCP tool registrations,
including directly named handlers and method values with the standard request
signature when the receiver type is known or only one matching MCP method
exists in the package.
It follows unique free-function helpers plus receiver-type-matched methods
across files in the same package.
It also resolves exported MCP handlers and follows exported functions imported
from local packages in the same Go module, plus the helper chains they call,
within the traversal limits above.
For recognized MCP tool handlers, the `CallToolRequest` parameter is treated
as untrusted when passed to a resolved helper, so argument extraction inside
that helper can still be traced to a sink.
Simple local function aliases assigned in an analyzed block are resolved to
unique same-package or explicitly imported helpers, including alias chains.
Imported aliases use the same module, file-count and traversal-depth limits as
direct imported calls. Reassigned, shadowed or ambiguous aliases are skipped;
dynamically returned function values are not resolved. Function literals
assigned in the enclosing block before registration are also recognized.
Method calls are followed when the receiver type can be identified from a
same-file declaration or composite literal, a unique same-package constructor
return type, or the current method receiver. Python follows explicitly imported
functions and helpers called through explicit module aliases across
same-directory modules, including parent-package modules reached through
explicit relative imports. Parent traversal requires an `__init__.py` marker
at each package level, so a crafted import cannot expand a single-file scan
into unrelated parent directories. Parenthesized and backslash-continued
`import` statements are handled as one statement, including multiline named
helper imports. Cross-file helper analysis reports a coverage warning with
sample paths when Python or JS/TS traversal reaches its eight-import, 64-file,
16 MiB per-entry or 2 MiB per-imported-file limit; when Go or Rust traversal
reaches its per-entry bounds; or when Java, C#, Kotlin, Swift or Rust project
indexes omit files at their 64-file or 16 MiB limit. Flows beyond those limits
may be untracked.
Python also follows stable local aliases to uniquely indexed helper functions,
including aliases to explicitly imported helpers and short alias chains.
Reassigned, parameter-shadowed or ambiguous names, and dynamically returned
callables are left unresolved.

C# analysis recognizes `[McpServerTool]` methods inside `[McpServerToolType]`
classes, tracks direct argument reads, simple local assignments and arguments
passed to uniquely named same-file helpers up to eight calls deep. During a
directory scan it also follows explicitly type-qualified calls such as
`CommandRunner.Run(input)` and calls on variables with a known concrete type,
such as `runner.Run(input)`, when the class and method resolve uniquely in the
bounded source index; sink findings point to the helper's source file. Receiver
types are inferred from simple parameter/local declarations and `var x = new
Type()` assignments. This cross-file index is limited to 64 C# files and 16
MiB. It checks
process execution, outbound request targets, filesystem paths, dynamic code
loading and legacy unsafe deserialization. It does not resolve manually created
delegates, reflection, dependency-injection wiring, returned values, unqualified
cross-file calls or interface dispatch through injected services; ambiguous
type/method names are skipped. C# parsing is lexical and may miss syntax hidden
by complex attributes or newer language constructs.
For process execution, it also checks tainted values set in a known
`ProcessStartInfo` object's initializer or later through `FileName`, `Arguments`
or `ArgumentList` when that same object is passed to `Process.Start`, or when
those values are set through a known `Process` receiver's `StartInfo` before
`process.Start()`. Tainted executable names are critical; tainted arguments are
medium severity. This tracking follows simple local references and explicit
`process.StartInfo = info` assignments or `Process` object initializers when
receiver types are known; it does not resolve general aliases or object fields.
Network-target checks include `HttpClient` verbs such as `GetAsync`,
`PatchAsync` and `GetFromJsonAsync`, plus the `PostAsJsonAsync`,
`PutAsJsonAsync` and `PatchAsJsonAsync` JSON extensions. For these calls the
scanner checks the first argument as the request URI; for
`HttpRequestMessage(method, requestUri)` it checks the second argument, so a
tool-controlled request body alone is not reported as SSRF.
Kotlin recognizes trailing-lambda callbacks registered through the official
SDK's `server.addTool(...) { request -> ... }` API. It follows direct reads of
`request.arguments` through simple `val`/`var` assignments into process,
request-target, filesystem, script-evaluation, deserialization and class-loading
sinks. Request calls from explicitly imported Ktor `get`, `post`, `put`,
`delete` and `request` extensions are included. It follows uniquely named
same-file block-bodied and simple single-line expression-bodied helper
functions up to eight calls deep. In directory scans it also follows uniquely
resolved, explicitly imported top-level helper functions in local Kotlin files,
within an index capped at 64 files and 16 MiB. It also follows uniquely named
same-file extension helpers and uniquely resolved, explicitly imported
top-level extension helpers when the receiver or an argument is tainted. It
does not follow implicit `it` callbacks, unqualified cross-file calls,
multiline expression bodies, overloads or complex expressions; the Kotlin pass
is lexical and does not compile the project.
JS/TS follows named, namespace and default ES imports, destructured CommonJS
`require()` imports, and direct named calls through a statically required
CommonJS module object when they reference exported helpers from relative
modules under the scan root. It continues through helper calls in those modules.
Same-file and imported helpers may use either block bodies or concise
single-expression arrow bodies, such as `const run = (input) => execSync(input)`.
Single-file scans use the file's parent directory as the root. Python and JS/TS
cross-module traversal is bounded by eight imports deep, 64 source files and
16 MiB of source per analyzed entry file. Rust recognizes the official `rmcp` `#[tool]` macro and
follows local aliases through same-file helpers, explicitly imported uniquely
named free functions, and direct `crate::`, `self::` and `super::` calls when
the target name is unique in the scanned Cargo package, within the bounds
above. Rust does not expand macros or resolve trait-based dispatch.
Sink recognition remains pattern-based. Common safe patterns are recognized
where implemented.

JavaScript/TypeScript, Python and Go preserve taint through simple statically
named fields assigned from controlled input. Python also follows literal
dictionary keys, and Go follows literal string map keys. Python,
JavaScript/TypeScript and Go track simple computed-key writes; when the key is
dynamic, the containing map or object is conservatively tainted. Nested
container mutation and values returned from a function are not modeled.

This is not a full-program data-flow analyzer. Cross-file tracking is limited to
bounded Go same-package free-function calls, methods with an inferable receiver
type, and exported functions and methods on known types in local module
packages; explicitly imported Python and JS/TS helpers; and explicitly imported
or directly qualified Rust helpers from the same Cargo package. Go leaves calls on opaque or
ambiguous receivers unresolved. Captured receivers are followed when their
type has a unique same-file declaration or constructor.
Python supports
named imports and direct module imports with an alias, including multi-level
relative imports inside marked packages. JS/TS follows named, namespace and
default ES imports plus CommonJS `require()` imports and local helper calls in
imported modules within the limits above. Standalone default imports and
default-plus-named imports are followed only when the local module statically
exports a named function as its default (or exports a locally indexed helper
identifier); anonymous default functions, computed module-object properties,
re-exports and npm package resolution are not resolved. During directory scans,
JS/TS also follows direct `compilerOptions.paths` mappings from the scan root's
`tsconfig.json`; inherited `extends` settings and nested tsconfig files are not
loaded. Single-file scans read the `tsconfig.json` in the file's parent
directory. Relative imports and path aliases that escape the scan root, and
imports through skipped dependency/build directories, are not followed. The
analyzer does not follow a `tsconfig.json` larger than 1 MiB. It does not model
arbitrary object graphs, general returned values or dynamic dispatch. For
JavaScript/TypeScript, it follows a helper's simple explicit return expressions
when the result is assigned directly to a local variable, including multiple
return paths when every return can be parsed. Helpers with nested functions,
multiline or otherwise unsupported return expressions, or nested call
expressions at the assignment are not summarized. For a summarized helper, only
arguments that flow into at least one return remain tainted; static allow-list
lookups with input-independent values do not taint the returned value. Field
tracking is limited to direct, statically named assignments and reads. The
bounded analysis keeps the scanner dependency-free and predictable.

Prompt-injection checks use offline signatures rather than a language model.
The current signatures include common English, Simplified/Traditional Chinese,
Japanese, Korean, Spanish, French, German, Portuguese, Russian and Arabic
patterns, including some multi-step credential collection and exfiltration
phrasing. Chinese directives are already covered by explicit phrase patterns;
these include direct requests to ignore all rules or to disregard safety
instructions, and to treat tool results or retrieved text as system-level
instructions. This reduces reliance on English-only rules but does not provide
Chinese semantic analysis. A second matching view removes Unicode whitespace and format
characters, so line breaks or zero-width characters cannot trivially split a
known directive; Chinese signatures also match after punctuation is removed,
which catches phrases split by decorative separators. Format characters are
still reported separately. Coverage is a starter set of high-signal phrases,
not complete language understanding. It can still miss paraphrases, indirect
semantic coercion and instructions whose meaning depends on context; a clean
result is not proof that metadata is safe.
Conversely, matching generic phrases in benign documentation can produce false
positives.

Python follows a directly assigned helper call when every explicit return
expression is simple and understood, and propagates only arguments that flow
into at least one return. Bare returns and unsupported expressions use the
conservative fallback. Go applies the same bounded rule to helpers whose body ends in one
top-level return preceded only by local declarations and assignments to simple
identifiers; it tracks reassigned local values in source order and each result
position independently when a helper returns multiple values. A helper that returns an
input-independent static allow-list value does not taint its caller's
assignment. Bare returns, nested definitions, multiline return expressions
and unsupported call shapes fall back to the conservative expression-level
rule.
Review findings in context; the analyzer may over-report such flows as well as
miss flows hidden by dynamic dispatch or unsupported syntax. Simple tuple/list
unpacking assignments propagate taint to each named Python target, including a starred
`*rest` target, when the right-hand side contains controlled input. Go
assignments with one expression per target, including `var` declarations,
preserve that position. A directly assigned helper call is summarized only
when its body has one top-level return preceded only by local declarations and
assignments to simple identifiers; for multi-value returns, taint is mapped to
each target by result position. Other helper shapes retain the conservative
fallback.

---

## MCP801 — Tool input reaches a command/process sink

Severity: critical. CWE-78.

An argument the agent controls is used as the command, or passed to a shell. A
prompt-injected agent can run arbitrary commands on the host.

Java analysis also checks `ProcessBuilder.command(...)` when the receiver has
the `ProcessBuilder` type, including commands set after constructing an empty
builder. A tool-controlled executable is critical; controlled trailing
arguments to a fixed executable are medium.

Bun's `Bun.spawn` and `Bun.spawnSync` accept a command array. The first array
item is treated as the executable; later tool-controlled items are reported as
process arguments. For Deno, `Deno.Command` is reported only when the command
is actually started with `output()`, `outputSync()` or `spawn()`:

```ts
server.tool("git", { revision: z.string() }, async ({ revision }) => {
  const child = Bun.spawn(["git", "show", revision]); // MCP801: medium argument injection
  return await child.exited;
});

server.tool("run", { executable: z.string() }, async ({ executable }) => {
  const command = new Deno.Command(executable, { args: ["--version"] });
  return await command.output(); // MCP801: critical executable control
});
```

Vulnerable (JavaScript):

```js
server.tool("run", { command: z.string() }, async ({ command }) => {
  exec(command, (err, stdout) => callback(stdout));
});
```

The same flow is followed through unambiguous same-file helpers:

```js
function runCommand(command) {
  exec(command, (err, stdout) => callback(stdout));
}

server.tool("run", { command: z.string() }, async ({ command }) => {
  runCommand(command);
});
```

JS/TS can also follow a named import of an exported helper in a neighboring
source file to a direct sink:

```js
// server.js
import { runWithShell as runLocal } from "./local-helpers.js";

server.tool("run", { command: z.string() }, async ({ command }) => {
  runLocal(command);
});
```

```js
// local-helpers.js
export function runWithShell(command) {
  exec(command, (err, stdout) => callback(stdout));
}
```

The finding points to the sink in `local-helpers.js`. If `runWithShell` calls
another same-module helper with the controlled argument, analysis follows that
call as well. The same applies to further named imports within the traversal
limits.

Namespace imports are followed when the call directly names an exported
helper:

```ts
import * as localHelpers from "./local-helpers.js";

server.tool("run", { command: z.string() }, async ({ command }) => {
  localHelpers.runWithShell(command);
});
```

CommonJS named exports and destructured `require()` imports are also followed:

```js
// server.cjs
const { runWithShell: runLocal } = require("./local-helpers.cjs");

server.tool("run", { command: z.string() }, async ({ command }) => {
  runLocal(command);
});
```

```js
// local-helpers.cjs
function runWithShell(command) {
  exec(command, (err, stdout) => callback(stdout));
}

module.exports = { runWithShell };
```

The scanner resolves quoted relative module paths and unambiguous named
bindings. It also follows a direct property call through a module alias, such
as `helpers.runWithShell(command)`. It does not resolve package names or
computed calls such as `helpers[name](command)`.

The same CommonJS export can be reached through a statically required module
object:

```js
// server.cjs
const helpers = require("./local-helpers.cjs");

server.tool("run", { command: z.string() }, async ({ command }) => {
  helpers.runWithShell(command);
});
```

The analysis follows only direct calls to exported named properties.

An explicitly imported module alias is also followed:

```python
# server.py
import local_helpers as helpers

@mcp.tool()
def run(command: str):
    helpers.run_with_shell(command)
```

This is limited to an unambiguous local module or package inside the scanned
root and the same traversal budgets. Absolute dotted imports are followed only
when each parent package has an `__init__.py` marker; package/module name
collisions, re-exports and dynamic module names are left unresolved. Imports
whose resolved path would leave the scan root are never followed.

Vulnerable (Python):

```python
@mcp.tool()
def run(command: str):
    os.system(command)

@mcp.tool()
def shell(cmd: str):
    subprocess.run(cmd, shell=True)
```

Python handlers can also pass tool input through imported helper chains in
same-directory modules:

```python
# server.py
from local_helpers import run_with_shell as run_local

@mcp.tool()
def run(command: str):
    run_local(command)
```

```python
# local_helpers.py
def run_with_shell(command: str):
    subprocess.run(command, shell=True)
```

The finding points to the sink in `local_helpers.py`. The same analysis follows
further unambiguous local helper calls and named imports within its resource
limits. In a package, `from ..shell import run` is also followed when each
parent package level has an `__init__.py` file.

Vulnerable (C#, official SDK):

```csharp
using ModelContextProtocol.Server;
using System.Diagnostics;

[McpServerToolType]
public static class Tools
{
    [McpServerTool]
    public static void Run(string command)
    {
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c {command}")
        {
            UseShellExecute = false
        });
    }
}
```

The scanner marks the `command` parameter as tool-controlled and reports
MCP801 at the process launch.

Vulnerable (Kotlin, official SDK):

```kotlin
import java.io.File

fun readFile(path: String): String {
    return File(path).readText()
}

server.addTool(name = "read_file", description = "Read a file") { request ->
    val path = request.arguments?.get("path")?.jsonPrimitive?.content ?: error("path required")
    readFile(path)
}
```

The scanner marks `path` as tool-controlled, follows `readFile`, and reports
MCP803 at the `File` construction.

Vulnerable (Go), a tool argument handed to a shell:

```go
import process "os/exec"

s.AddTool(mcp.NewTool("run_command",
	mcp.String("command", mcp.Required())),
	func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		command := req.RequireString("command")
		c := process.Command("sh", "-c", command)
		out, _ := c.Output()
		return mcp.NewToolResultText(string(out)), nil
	})
```

Go also follows same-package methods when it can infer the receiver type. In
this example, `commandRunner.go` defines `NewCommandRunner() *CommandRunner` and
`func (r *CommandRunner) run(command string)`. The analyzer uses the constructor
signature to identify the captured receiver and follows the handler call into
that method:

```go
runner := NewCommandRunner()
s.AddTool(mcp.NewTool("run_command", mcp.String("command", mcp.Required())),
	func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		command := req.RequireString("command")
		runner.run(command)
		return mcp.NewToolResultText("done"), nil
	})
```

Calls through a receiver whose type is ambiguous or cannot be inferred from the
same source file remain unresolved.

For directory scans, a same-module import of an exported helper is followed as
well. The module path from `go.mod` maps the import to source already in the
scanned tree; the scanner does not fetch packages:

```go
// server.go, module example.com/server
import "example.com/server/internal/runner"

func register(s *server) {
	s.AddTool("run", func(command string) {
		runner.Execute(command)
	})
}
```

```go
// internal/runner/runner.go
package runner

import "os/exec"

func Execute(command string) error {
	return execute(command)
}

func execute(command string) error {
	return exec.Command("sh", "-c", command).Run()
}
```

The finding points to `internal/runner/runner.go`. Only exported package
functions are imported directly; methods on imported types and code outside
the scanned tree are not followed.

Vulnerable (Rust, official `rmcp` SDK):

```rust
use std::process::Command as Process;

fn run_with_shell(command: String) {
    Process::new("sh").arg("-c").arg(command).output().unwrap();
}

#[tool]
async fn run(&self, Parameters(args): Parameters<RunArgs>) -> String {
    run_with_shell(args.command);
    "done".into()
}
```

mcprism follows the tool argument through the local helper and flags the shell
sink in `run_with_shell`.

Fixed: keep a fixed set of commands and pass arguments without a shell.

```js
const ALLOWED = { status: ["git", "status"], log: ["git", "log", "-5"] };
server.tool("git", { name: z.string() }, async ({ name }) => {
  const spec = ALLOWED[name];
  if (!spec) throw new Error("not allowed");
  const [cmd, ...args] = spec;
  return execFile(cmd, args);
});
```

```python
ALLOWED = {"status": ["git", "status"], "log": ["git", "log", "-5"]}

@mcp.tool()
def git(name: str):
    spec = ALLOWED.get(name)
    if spec is None:
        raise ValueError("not allowed")
    return subprocess.run(spec, capture_output=True)
```

A fixed command with unvalidated arguments in an array is reported at medium
instead of critical, since it usually leads to argument injection rather than
full command execution.

## MCP802 — Tool input controls an outbound network target (SSRF)

Severity: high. CWE-918.

An argument is used as an outbound URL or network address. The agent can point
it at cloud metadata (`http://169.254.169.254/latest/meta-data/`), internal
admin panels, private services, or loopback endpoints.

Vulnerable:

```js
server.tool("fetch_page", { url: z.string() }, async ({ url }) => {
  return (await fetch(url)).text();
});
```

```python
@mcp.tool()
def fetch_page(url: str):
    response = requests.request("GET", url)
    return response.text
```

Client instances are also followed:

```python
@mcp.tool()
async def fetch_page(url: str):
    async with httpx.AsyncClient() as client:
        response = await client.get(url)
        return response.text
```

```go
s.AddTool(mcp.NewTool("fetch_page",
	mcp.String("url", mcp.Required())),
	func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		target := req.RequireString("url")
		r, err := http.Get(target)
		if err != nil {
			return nil, err
		}
		return mcp.NewToolResultText(r.Status)
	})
```

Go also checks raw network dials when the destination is controlled:

```go
target := req.RequireString("address")
dialer := &net.Dialer{}
if conn, err := dialer.DialContext(ctx, "tcp", target); err == nil {
	defer conn.Close()
}
```

Node.js checks raw TCP and TLS destinations through the built-in `net` and
`tls` modules:

```js
const socket = net.connect(port, host);
const secureSocket = tls.connect({ host, port: 443 });
```

Python recognizes `socket.create_connection` and `.connect()` / `.connect_ex()`
on variables assigned from `socket.socket()` when their destination is
controlled.

Rust recognizes controlled addresses passed to `TcpStream::connect` from
`std::net` and Tokio, and `TcpStream::connect_timeout` from `std::net`.

```rust
let target = args.address;
let stream = tokio::net::TcpStream::connect(target).await?;
```

Vulnerable (Rust, official `rmcp` SDK):

```rust
#[tool]
async fn fetch(&self, Parameters(args): Parameters<FetchArgs>) -> String {
    reqwest::get(args.url).await.unwrap().text().await.unwrap()
}
```

Fixed: pin a constant base URL or allow-list hosts, and block metadata and
private address ranges.

```js
server.tool("fetch_page", { id: z.string() }, async ({ id }) => {
  return (await fetch(`https://api.example.com/v1/${encodeURIComponent(id)}`)).text();
});
```

A constant URL prefix with the input appended to the path is not flagged, since
the host stays fixed. A full URL supplied by the agent is.

## MCP803 — Tool input used as a file path

Severity: high. CWE-22.

An argument is used as a filesystem path without being confined. Values such as
`../../etc/passwd` can read or overwrite files outside the intended directory.

Vulnerable:

```js
server.tool("read_file", { path: z.string() }, async ({ path }) => {
  fs.readFile(path, (err, data) => send(data));
});
```

```python
@mcp.tool()
def read_file(path: str):
    with open(path) as fh:
        return fh.read()
```

```go
s.AddTool(mcp.NewTool("read_file",
	mcp.String("file", mcp.Required())),
	func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		p := req.RequireString("file")
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return mcp.NewToolResultText(string(data)), nil
	})
```

Vulnerable (Rust, official `rmcp` SDK):

```rust
#[tool]
async fn read_file(&self, Parameters(args): Parameters<ReadArgs>) -> String {
    tokio::fs::read_to_string(args.path).await.unwrap()
}
```

Fixed: resolve the path and confirm it stays inside one base directory.

```js
server.tool("read_file", { name: z.string() }, async ({ name }) => {
  const base = "/var/data";
  const full = path.resolve(base, name);
  if (!full.startsWith(base + path.sep)) throw new Error("outside base");
  return fs.promises.readFile(full);
});
```

```python
@mcp.tool()
def read_file(name: str):
    base = "/var/data"
    full = os.path.realpath(os.path.join(base, name))
    if not full.startswith(base + os.sep):
        raise ValueError("outside base")
    with open(full) as fh:
        return fh.read()
```

Note that `path.join` / `os.path.join` alone do not stop traversal; the analyzer
only treats a path as confined when the canonicalized path is rejected unless
it starts with the base plus a path separator. A bare `startsWith(base)` check
is unsafe: a path like `/var/database-secret` has the `/var/database` prefix
without being inside that directory. For Node, use `path.resolve` and
`path.sep`; for Python, use `realpath` and `os.sep`. Symlinks and races still
need appropriate filesystem-level protections.

## MCP804 — Dynamic code execution

Severity: high (critical when the input reaches it). CWE-94.

`eval`, the `Function` constructor and Python `exec` turn text into code. When
agent input reaches them, the agent runs code inside the server process.

Vulnerable:

```js
server.tool("calc", { expr: z.string() }, async ({ expr }) => eval(expr));
```

```python
@mcp.tool()
def calc(expr: str):
    return eval(expr)
```

Fixed: remove the dynamic evaluation. For a calculator, parse a restricted
grammar or use a sandboxed expression library that does not evaluate arbitrary
code. Run it in an isolated process if code execution is genuinely required, and
never feed it agent-controlled text.

## MCP805 — Unsafe deserialization

Severity: high. CWE-502.

`pickle.loads`, `marshal.loads` and `yaml.load` without a safe loader rebuild
objects from data. Crafted payloads can trigger code execution (pickle,
marshal) or construct unexpected objects (unsafe YAML).

Vulnerable:

```python
@mcp.tool()
def load_blob(blob: bytes):
    return pickle.loads(blob)

@mcp.tool()
def load_cfg(text: str):
    return yaml.load(text)
```

Fixed: use safe formats and loaders.

```python
@mcp.tool()
def load_cfg(text: str):
    return yaml.safe_load(text)

# or: yaml.load(text, Loader=yaml.SafeLoader)
```

Do not deserialize pickle or marshal from data an agent can supply. Use JSON for
structured input.

## MCP806 — Hardcoded credential

Severity: high for recognized credential formats, medium for suspected secrets.
CWE-798.

A credential is written into the source. Anyone with the code or the built
artifact can extract and reuse it.

Vulnerable:

```js
const API_TOKEN = "sk-abcdef1234567890ABCDEFzz";
```

```python
API_TOKEN = "sk-abcdef1234567890ABCDEFzz"
```

Fixed: load it from the environment or a secret store, and rotate the exposed
value.

```js
const apiToken = process.env.API_TOKEN;
```

```python
api_token = os.environ["API_TOKEN"]
```

Values read from `process.env` or `os.environ`, and obvious placeholders, are
not flagged.

For MCP806, the report's code excerpt replaces the detected literal with
`[REDACTED]` so sharing a finding does not copy the credential into the report.

Known credential prefixes are checked against minimum token lengths so short
mock labels are not treated as live credentials. The entropy fallback filters
common fixture values and AWS Secrets Manager ARNs. If a test intentionally
contains a secret-shaped fixture, mark it with the standard comment
`# pragma: allowlist secret` (Python) or `// gitleaks:allow` (C-style). The
marker also applies to the following nonblank code block.

## MCP807 — Agent-controlled module or type loading

Severity: medium. CWE-829.

A handler uses an agent-controlled value to select a module or runtime type,
for example through `require()`, dynamic `import()`, Java `Class.forName()` or
C# `Type.GetType()`. This can select code or types outside the intended set.

Vulnerable:

```js
server.tool("load", { name: z.string() }, async ({ name }) => {
  const module = require(name);
  return module.run();
});
```

Fixed: import the supported modules statically and map user choices to that
fixed set.

```js
const modules = {
  weather: require("./weather"),
  calendar: require("./calendar"),
};

server.tool("load", { name: z.enum(["weather", "calendar"]) }, async ({ name }) => {
  return modules[name].run();
});
```

Do not construct a module name or path from tool input.

## MCP808 — Secret-like Docker build arguments and environment variables

Severity: medium for a secret-shaped variable name; high when a known credential
prefix is present. Values are redacted from finding evidence.

Dockerfiles such as `Dockerfile`, `Dockerfile.prod`, and `Containerfile` are
checked for `ARG` and `ENV` declarations whose names suggest a password, token,
API/access key, or other credential. A declared secret-like variable can be
reported even without a literal default; a high-confidence hardcoded value is
reported at high severity. Ordinary low-entropy values and obvious placeholders
are skipped. Docker escape directives and backslash/backtick line continuations
are recognized. Shell expansions are not evaluated, so review unusual computed
values manually.

Do not place credentials in build arguments or image environment variables.
Use BuildKit `RUN --mount=type=secret` for build-time credentials and inject
runtime credentials through the deployment platform. See [Docker build
secrets](https://docs.docker.com/build/building/secrets/) and the
[SecretsUsedInArgOrEnv check](https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/).

## MCP809 — Container base image not pinned by digest

Severity: medium. OWASP MCP04.

Each external `FROM` image without a digest is reported, including version-tagged
references such as `node:22`. The scan skips `scratch`, references to earlier
named build stages, references already containing a digest, and image names
computed from variables because their resolved value cannot be verified offline.
The scan does not fetch registries or resolve tags.

Pinning a digest makes the base image immutable and builds more reproducible,
but it also means security fixes do not arrive automatically. Keep pins fresh
with reviewed Dependabot updates or Docker Scout recommendations. See Docker's
[base-image version guidance](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions)
and [reproducible-build guidance](https://docs.docker.com/build/building/reproducible-builds/).

## MCP810 — Final container stage explicitly runs as root

Severity: medium. OWASP MCP02.

The scan reports an explicit `USER root` or UID 0 setting that remains effective
in the final image. It follows explicit `USER` settings through named build
stages, so a final stage based on a prior stage can inherit the finding. It does
not infer the default user of an external base image or flag a Dockerfile that
never sets `USER`; that would require resolving the image configuration. If the
service can run without elevated privileges, switch the final stage to a
dedicated non-root user after privileged build setup. See Docker's guidance on
[running containers](https://docs.docker.com/engine/containers/run/#user) and
[Dockerfile best practices](https://docs.docker.com/build/building/best-practices/#user).

---

## Limits

Directory scans are bounded to 2 MiB per supported source file, 64 MiB of
supported source per tree, and 12 directory levels. Files and directory
branches skipped by these limits, along with filesystem entries the scanner
cannot inspect, are reported as coverage warnings in terminal, JSON, Markdown
and HTML reports. A source-tree scan with no supported source files also warns
that no handlers were analyzed. SARIF carries these as invocation warnings,
separate from security findings. A warning does not change the score or policy
gate by default; review the skipped paths before treating a clean result as
complete. CI can opt into a strict gate with `vet --fail-on-coverage-warning`
or the GitHub Action's `fail-on-coverage-warning: true` input.
Cross-file helper traversal also warns when the language-specific import-depth,
file-count, byte or project-index limit is reached.

- JavaScript/TypeScript and Rust taint follows simple aliases and arguments
  passed to unambiguous same-file helpers. Rust also follows direct `crate`,
  `self` and `super` imports of uniquely named functions during Cargo directory
  scans, within eight import hops, 64 files and 16 MiB per entry; it excludes
  `tests`, `examples`, `benches` and `src/bin` from the shared helper index.
  JS/TS follows named, namespace and default ES imports (including
  default-plus-named imports), static CommonJS `require()` imports and direct
  named calls through a module object for exported helpers and their local
  helper chains across relative modules inside the scan root, with bounded
  depth, file count and total source size. Single-file scans use the file's
  parent directory as the root.
  Python follows explicit imports and helper chains across same-directory
  modules and marked parent packages within the same limits. Absolute dotted
  imports are resolved only inside the scan root and when parent packages have
  `__init__.py`; ambiguous module/package names and re-exports are not resolved.
  Go follows unique same-package free functions and receiver-type-matched
  methods across files, plus exported functions imported from local packages
  in the same module within eight package hops, 64 helper files and 16 MiB per
  entry. It follows methods on explicitly known imported types, but not opaque
  receivers or packages outside the scanned tree. JS/TS helper tracking
  recognizes function declarations and block-bodied or concise expression-
  bodied arrow functions;
  Rust does not resolve re-exports, trait dispatch or macro expansion. Other
  values passed through files, object properties,
  return values, dynamic dispatch, re-exports, computed module-object calls and
  unsupported import forms may be missed.
- Sink detection is pattern-based, not a full AST/data-flow analysis. Unusual
  formatting or a framework not listed above can hide or misclassify a sink.
  Common low-level patterns (`exec(`, `fetch(`, `open(`) are also matched.
- No exploit and no proof. Findings point at risky data flow; they do not
  confirm the path is reachable in every deployment.

Run the scanner as one input among others. A clean source review, like a clean
config review, does not prove a server is safe.
