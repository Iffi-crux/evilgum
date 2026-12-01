# Dependency locks and the RC3 release

`runtime-py311-linux.lock` includes the existing pinned Python 3.11 Linux runtime and the additional RC3 dependencies. On 10 November 2026, its wheels and the RC3 application wheels were installed into a fresh virtual environment without network access and with hash enforcement; `pip check` passed. The NLP model's equivalent version pin was used for the offline installation, with the same wheel hash as the direct URL in the committed lock. `runtime.in` includes the RC3 additions.

`test-py311-linux.lock` combines that runtime with the pinned test-only dependencies. The complete set installed offline with hash enforcement and passed `pip check`. In the clean test container, 1,222 tests passed in the full run; the two failures caused by its read-only default data directory passed when rerun with a writable temporary directory. Three other environment-sensitive cases also passed in that targeted rerun. The core suite separately passed all 1,224 tests in the existing WSL test environment.

The private Enterprise release directory `.phase3-work/launch-candidate-rc3/` contains the tested application wheels, the released image archive, and the incremental hash-pinned additions used to build on the matching previous image. That incremental lock alone is not a full runtime lock. Before using any regenerated image in production, test its behavior and rollback; an identical set of pinned package versions does not itself establish identical image bytes or runtime configuration.

Runtime-security features remain disabled unless explicitly configured and validated.

The RC4 SSE update does not change the pinned third-party dependency set. The
RC4 application wheels are distinct from the previously tested RC3 wheels;
verify their hashes separately when packaging a new release.
