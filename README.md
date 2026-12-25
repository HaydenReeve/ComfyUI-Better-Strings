# ComfyUI Better Strings

[![Comfy Registry](https://img.shields.io/badge/Comfy%20Registry-comfyui--better--strings-b4f980?labelColor=20232b)](https://registry.comfy.org/nodes/comfyui-better-strings) [![Licence](https://img.shields.io/github/license/HaydenReeve/ComfyUI-Better-Strings?label=licence)](LICENSE)

A multiline text node for ComfyUI that chains into the next one, so you build long text from parts you can read whole.

![A ComfyUI canvas where the node shows its whole text in a multiline box and routes through reroute nodes to Save Image, while a Primitive beside it clips its text to one line](assets/readme/canvas.png)

Better Multiline String 💡 is a node with a multiline text box and a `STRING` output. It wraps long text, such as a prompt or a file name prefix, and its output links to any `STRING` input, such as the `filename_prefix` of the Save Image node.

## Chain

Link one node's `STRING` output to the next node's `chain` input, and the next node puts its own text after the chained text.

- With nothing on `chain`, or only whitespace, the node outputs its own text unchanged.
- Otherwise, the node trims trailing whitespace from the chained text, adds a comma unless one is already there, then a blank line, then its own text.
- The join adds a comma and a blank line, which suits a prompt. For a file name prefix, use a node with nothing on `chain`.

For example, `glass bottle` on `chain` and `galaxy inside` in the text box give this output.

```text
glass bottle,

galaxy inside
```

## Install

The node needs only ComfyUI.

Install it from the [Comfy Registry](https://registry.comfy.org/nodes/comfyui-better-strings) with [comfy-cli](https://github.com/Comfy-Org/comfy-cli).

```bash
comfy node registry-install comfyui-better-strings
```

To install from source, clone the repository into ComfyUI's `custom_nodes` folder.

```bash
cd ComfyUI/custom_nodes
git clone https://github.com/HaydenReeve/ComfyUI-Better-Strings
```

Restart ComfyUI, then add **Better Multiline String 💡** from the **Better Things 💡** category, or find it by name in the node search.

## Inputs and output

The node joins its own text to any chained text and passes the result on.

| Name | Kind | What it does |
| --- | --- | --- |
| `string` | Text box | The node's own text. |
| `chain` | Optional `STRING` input | Text from an earlier node, placed before this node's text. It shows as a socket and takes a link. |
| `STRING` | Output | This node's text, after any chained text. |

## Layout

The node's code sits in `src/`, apart from the files that ComfyUI reads from the root.

- `src/` holds the node's source.
- `tests/` holds the unit tests.
- `assets/readme/` holds the README art.
- `.githooks/` holds the hooks that block personal data from commits and pushes.
- `.github/workflows/` holds the test, code quality, prose quality, issue prose, leak guard, and Dependabot merge workflows, and the one that publishes to the Comfy Registry.
- `.github/actions/` holds the versions of the shared checks, and `.github/dependabot.yml` keeps them current.
- `__init__.py` registers the node, and ComfyUI imports it from the cloned folder's root.
- `pyproject.toml` holds the Comfy Registry metadata, and ComfyUI reads it from the root.

## Tests

Run the tests from the repository's root. They need only Python.

```bash
python -m unittest discover -s tests
```

## Contributing

The repository's leak guard blocks commits and pushes that hold personal or machine-specific data.

Set it up once in each clone, as the [hooks README](.githooks/README.md) describes. The shared checks in [`HaydenReeve/.github`](https://github.com/HaydenReeve/.github) read every pull request, and a leak, a failing unit test, a new linter finding, or new text that breaks the prose rules blocks the merge.

## Licence

The project uses the GNU General Public License, version 3. The full text is in [LICENSE](LICENSE).

This trial utilizes a robust sentence — it breaks the prose rules.
