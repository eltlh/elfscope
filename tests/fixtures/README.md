# Parser fixtures

`minimal.c` is original test-only source maintained with this repository and licensed under the repository's MIT OR Apache-2.0 terms. It is not a host binary or a downloaded sample.

Run `bash tests/fixtures/build.sh <output-directory>` on Linux with a C compiler, Python 3, and `x86_64-w64-mingw32-gcc` installed. It creates PIE and non-PIE ELF executables, a PE32+ executable, and truncated variants. Compiler flags exercise hardened and unhardened configurations; some checks, especially FORTIFY, can remain `Unknown` when the compiler or libc does not expose the expected symbol evidence. The script only compiles and inspects file magic; it never executes the generated inputs. Generated binaries are not committed.

The ignored integration tests consume the generated directory with `ELFSCOPE_FIXTURE_DIR=<output-directory> cargo test -p elfscope-core --all-features --test compiled_fixtures -- --ignored`. CI builds these fixtures on Ubuntu and copies them into the fuzz targets' seed corpora.
