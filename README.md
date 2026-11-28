# FIXVALE

**A Conservative Python Static Analysis Tool**

FIXVALE is a lightweight Python source code analysis tool designed to identify potential issues in Python files and help developers review their code.

It focuses on conservative analysis rather than aggressive automatic modifications.

## Features

- Python syntax error detection
- Possible undefined name detection
- Unused import detection
- Duplicate import detection
- Mutable default argument detection
- `None` comparison checks
- Bare `except` detection
- Conservative repair handling
- Analysis reports with issue descriptions and suggestions
- Creates a separate output copy without overwriting the original source file

## How It Works

FIXVALE analyzes a Python source file using Python's built-in analysis capabilities.

It examines the source code, reports potential problems, and applies only supported conservative repairs.

The original source file is preserved.

## Usage

1. Download or clone this repository.
2. Open a terminal in the project directory.
3. Run:

```bash
python fixvale.py
```

4. Enter the path of the Python file you want to analyze.
5. Review the analysis report and generated output copy.

## Example

Input:

```python
name = "Kevin"
print(nam)
```

FIXVALE can identify `nam` as a possible undefined name and suggest checking whether `name` was intended.

## Project Status

**Current release: v1.0**

FIXVALE is an experimental project under active development.

Future versions may improve analysis accuracy, repair validation, and supported issue detection.

## Important Notes

- Always review suggested repairs.
- Static analysis cannot guarantee that a program is free of bugs.
- FIXVALE does not guarantee that every detected issue can be automatically repaired.
- Keep backups of important source files.
- As it is currently in its initial version, some features may be missing or may not function correctly.

## Development & Acknowledgements

FIXVALE was originally conceptualized and initiated by its developer.

The project architecture, core idea, requirements, and development direction were established by the developer. AI-assisted development tools, including **Claude by Anthropic**, were used to assist with code development, refinement, and improvements.

FIXVALE is an independently developed project with AI-assisted contributions.

## Author

Developed by Valency and Legacy
