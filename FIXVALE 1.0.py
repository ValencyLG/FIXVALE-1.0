"""FIXVALE v1.0: conservative static analysis for one Python source file."""

from __future__ import annotations

import ast
import builtins
import io
import os
import sys
import symtable
import tokenize
from dataclasses import dataclass
from pathlib import Path


VERSION = "1.0"


@dataclass
class Finding:
    category: str
    kind: str
    line: int | None
    severity: str
    description: str
    suggestion: str
    confidence: str
    status: str


def add_finding(findings, category, kind, node, severity, description,
                suggestion, confidence="", status="REVIEW"):
    findings.append(Finding(
        category, kind, getattr(node, "lineno", None), severity,
        description, suggestion, confidence, status,
    ))


def _import_names(tree):
    imports = []
    scopes = {}
    bindings = {}
    parents = {0: None}
    kinds = {0: "module"}
    next_scope = 1

    class Collector(ast.NodeVisitor):
        scope = 0

        def _new_scope(self, kind, parent=None):
            nonlocal next_scope
            scope_id = next_scope
            next_scope += 1
            parents[scope_id] = self.scope if parent is None else parent
            kinds[scope_id] = kind
            bindings[scope_id] = set()
            return scope_id

        def visit_Import(self, node):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imports.append((local, node, alias.name, self.scope))
                bindings.setdefault(self.scope, set()).add(local)

        def visit_ImportFrom(self, node):
            if node.module == "__future__":
                return
            for alias in node.names:
                if alias.name != "*":
                    local = alias.asname or alias.name
                    imports.append((local, node,
                                    f"{node.module or ''}.{alias.name}", self.scope))
                    bindings.setdefault(self.scope, set()).add(local)

        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load):
                scopes.setdefault(self.scope, set()).add(node.id)
            else:
                bindings.setdefault(self.scope, set()).add(node.id)

        def _visit_nested_scope(self, body, kind, parameters=(), parent=None):
            prior = self.scope
            self.scope = self._new_scope(kind, parent)
            bindings[self.scope].update(arg.arg for arg in parameters)
            try:
                for child in body:
                    self.visit(child)
            finally:
                self.scope = prior

        def visit_FunctionDef(self, node):
            bindings.setdefault(self.scope, set()).add(node.name)
            for child in (*node.decorator_list, *node.args.defaults,
                          *(value for value in node.args.kw_defaults if value is not None)):
                self.visit(child)
            arguments = (*node.args.posonlyargs, *node.args.args,
                         *node.args.kwonlyargs)
            for argument in arguments:
                self.visit(argument)
            if node.args.vararg:
                self.visit(node.args.vararg)
            if node.args.kwarg:
                self.visit(node.args.kwarg)
            if node.returns:
                self.visit(node.returns)
            parameters = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if node.args.vararg:
                parameters.append(node.args.vararg)
            if node.args.kwarg:
                parameters.append(node.args.kwarg)
            parent = parents[self.scope] if kinds.get(self.scope) == "class" else self.scope
            self._visit_nested_scope(node.body, "function", parameters, parent)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, node):
            bindings.setdefault(self.scope, set()).add(node.name)
            for child in (*node.decorator_list, *node.bases, *node.keywords):
                self.visit(child)
            self._visit_nested_scope(node.body, "class")

        def visit_Lambda(self, node):
            for default in (*node.args.defaults,
                            *(value for value in node.args.kw_defaults if value is not None)):
                self.visit(default)
            parameters = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if node.args.vararg:
                parameters.append(node.args.vararg)
            if node.args.kwarg:
                parameters.append(node.args.kwarg)
            parent = parents[self.scope] if kinds.get(self.scope) == "class" else self.scope
            self._visit_nested_scope([node.body], "function", parameters, parent)

        def _visit_comprehension(self, node, result_nodes):
            generators = node.generators
            if not generators:
                return
            self.visit(generators[0].iter)
            prior = self.scope
            parent = parents[prior] if kinds.get(prior) == "class" else prior
            self.scope = self._new_scope("comprehension", parent)
            try:
                for index, generator in enumerate(generators):
                    if index:
                        self.visit(generator.iter)
                    self.visit(generator.target)
                    for condition in generator.ifs:
                        self.visit(condition)
                for result in result_nodes:
                    self.visit(result)
            finally:
                self.scope = prior

        def visit_ListComp(self, node):
            self._visit_comprehension(node, [node.elt])

        visit_SetComp = visit_ListComp
        visit_GeneratorExp = visit_ListComp

        def visit_DictComp(self, node):
            self._visit_comprehension(node, [node.key, node.value])

    Collector().visit(tree)
    return imports, scopes, bindings, parents


def analyze(source):
    findings = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        detail = getattr(exc, "msg", None) or str(exc)
        add_finding(findings, "BLOCKED", "Syntax error", exc, "error",
                    detail, "Correct the syntax manually, then analyze again.",
                    status="BLOCKED")
        return findings, None

    try:
        symbol_table = symtable.symtable(source, "<source>", "exec")
    except (SyntaxError, ValueError) as exc:
        add_finding(findings, "BLOCKED", "Static analysis failed", exc, "error",
                    str(exc), "Review the source manually; FIXVALE could not analyze it safely.",
                    status="BLOCKED")
        return findings, None

    module_symbols = {symbol.get_name(): symbol for symbol in symbol_table.get_symbols()}
    defined = {
        name for name, symbol in module_symbols.items()
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace()
    }
    builtins_names = set(dir(builtins)) | {
        "__name__", "__file__", "__package__", "__doc__", "__annotations__",
        "__builtins__", "__spec__", "__loader__", "__cached__",
    }
    imports, scope_usages, scope_bindings, scope_parents = _import_names(tree)

    seen = set()
    for local, node, imported, scope in imports:
        key = (type(node), getattr(node, "module", None), imported,
               getattr(node, "level", 0), local, scope)
        if key in seen:
            add_finding(findings, "REVIEW", "Duplicate import", node,
                        "warning", f"'{imported}' appears to be imported more than once.",
                        "Remove a duplicate only after checking import side effects.")
        seen.add(key)

    for local, node, imported, scope in imports:
        used = False
        for usage_scope, names in scope_usages.items():
            if local not in names:
                continue
            current = usage_scope
            while current is not None and current != scope:
                if local in scope_bindings.get(current, set()):
                    break
                current = scope_parents.get(current)
            if current == scope:
                used = True
                break
        if not used:
            add_finding(findings, "REVIEW", "Possibly unused import", node,
                        "info", f"Imported name '{local}' is not referenced in the file.",
                        "Check whether the import is intentionally used for registration or side effects.")

    unresolved = set()
    load_nodes = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            current = load_nodes.get(node.id)
            if current is None or node.lineno < current.lineno:
                load_nodes[node.id] = node

    has_star_import = any(
        isinstance(node, ast.ImportFrom) and
        any(alias.name == "*" for alias in node.names)
        for node in ast.walk(tree)
    )

    tables = [symbol_table]
    while tables:
        table = tables.pop()
        if table is not symbol_table:
            for symbol in table.get_symbols():
                if symbol.is_global() and symbol.is_assigned():
                    defined.add(symbol.get_name())
        tables.extend(table.get_children())

    dynamic_namespace = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id == "exec":
            dynamic_namespace = True
            add_finding(findings, "REVIEW", "Dynamic namespace", node, "info",
                        "exec can create names that static analysis cannot resolve.",
                        "Review unresolved names manually; FIXVALE does not execute this code.")
        elif (isinstance(node.func, ast.Attribute) and node.func.attr == "update" and
              isinstance(node.func.value, ast.Call) and
              isinstance(node.func.value.func, ast.Name) and
              node.func.value.func.id == "globals"):
            dynamic_namespace = True
            add_finding(findings, "REVIEW", "Dynamic namespace", node, "info",
                        "globals().update can add names outside static analysis.",
                        "Review unresolved names manually; FIXVALE does not execute this code.")

    if not has_star_import and not dynamic_namespace:
        tables = [symbol_table]
        while tables:
            table = tables.pop()
            for symbol in table.get_symbols():
                name = symbol.get_name()
                if (symbol.is_referenced() and name not in builtins_names and
                        ((table is symbol_table and name not in defined) or
                         (table is not symbol_table and symbol.is_global() and name not in defined))):
                    unresolved.add(name)
            tables.extend(table.get_children())

    for name in sorted(unresolved):
        add_finding(findings, "REVIEW", "Possible undefined name", load_nodes.get(name),
                    "warning", f"'{name}' is read but no module-level definition was found.",
                    "Check for a missing definition/import or a name provided dynamically.")

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for index, (op, comparator) in enumerate(zip(node.ops, node.comparators)):
                previous = node.left if index == 0 else node.comparators[index - 1]
                if (isinstance(op, (ast.Eq, ast.NotEq)) and
                        ((isinstance(comparator, ast.Constant) and comparator.value is None) or
                         (isinstance(previous, ast.Constant) and previous.value is None))):
                    add_finding(findings, "REVIEW", "None comparison", node,
                                "warning", "Equality is used to compare with None.",
                                "Consider 'is None' or 'is not None'; changing this may affect custom equality behavior.")
                if (isinstance(op, (ast.Is, ast.IsNot)) and
                        any(isinstance(value, ast.Constant) and value.value is not None
                            for value in (previous, comparator))):
                    add_finding(findings, "REVIEW", "Identity comparison with a value",
                                node, "warning",
                                "Identity is used to compare against a non-None literal.",
                                "Use equality for value comparison unless object identity is intentional.")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [
                value for value in node.args.kw_defaults if value is not None
            ]
            for default in defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add_finding(findings, "REVIEW", "Mutable default argument", default,
                                "warning", "A mutable object is created once and reused as a default value.",
                                "Consider using None and creating a new object inside the function.")
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            add_finding(findings, "REVIEW", "Bare except", node, "warning",
                        "This handler catches every exception, including system-exit signals.",
                        "Catch the specific exception types the code expects.")

    findings.sort(key=lambda item: (item.line or 0, item.kind, item.description))
    return findings, tree


def _read_source(path):
    raw = path.read_bytes()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    return raw.decode(encoding), encoding


def apply_safe_repairs(source, findings, tree):
    records = []
    lines = source.splitlines()
    for finding in findings:
        if finding.kind != "Duplicate import":
            continue
        line = finding.line
        original = lines[line - 1] if line and line <= len(lines) else "(source line unavailable)"
        finding.category = "REVIEW"
        finding.status = "Not applied; import side effects cannot be excluded"
        finding.suggestion = "Review whether the repeated import is intentional before removing it."
        records.append({
            "line": line or 0,
            "original": original,
            "repaired": "(unchanged)",
            "reason": "Import execution or hook behavior may be observable; automatic removal is disabled.",
            "validation": "Rejected before modification; source preserved",
        })
    return source, records


def _desktop_directory():
    candidates = []
    if sys.platform == "win32":
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "Desktop")
            candidates.append(Path(os.path.expandvars(value)))
        except (ImportError, OSError):
            pass
    user_profile = os.environ.get("USERPROFILE")
    if user_profile:
        candidates.append(Path(user_profile) / "Desktop")
    home = Path.home()
    candidates.extend((home / "Desktop", home / "OneDrive" / "Desktop"))
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def _unique_output_path(directory, original):
    stem = f"FIXVALE_REPAIRED_{original.stem}"
    suffix = original.suffix
    candidate = directory / f"{stem}{suffix}"
    number = 2
    while os.path.lexists(candidate):
        candidate = directory / f"{stem}_{number}{suffix}"
        number += 1
    if candidate.resolve() == original.resolve():
        raise OSError("Output path would refer to the original file.")
    return candidate


def _write_new_file(directory, original, contents, encoding):
    payload = contents.encode(encoding)
    while True:
        output = _unique_output_path(directory, original)
        try:
            descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        except FileExistsError:
            continue
        try:
            created_stat = os.fstat(descriptor)
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        try:
            stream = os.fdopen(descriptor, "wb")
            descriptor = None
            with stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            return output.resolve()
        except BaseException:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            try:
                current_stat = os.lstat(output)
                same_file = (created_stat.st_ino != 0 and current_stat.st_ino != 0 and
                             (created_stat.st_dev, created_stat.st_ino) ==
                             (current_stat.st_dev, current_stat.st_ino))
                if same_file:
                    output.unlink()
            except (OSError, ValueError):
                pass
            raise


def save_copy(original, contents, encoding):
    try:
        desktop = _desktop_directory()
    except (OSError, RuntimeError, ValueError) as exc:
        desktop = None
        print(f"Could not locate the Desktop folder: {exc}")
    if desktop is not None:
        try:
            return _write_new_file(desktop, original, contents, encoding), True
        except OSError as exc:
            print(f"Could not save to Desktop: {exc}")
    else:
        print("Could not locate an existing Desktop folder.")

    while True:
        entered = input("Enter an existing output directory (or press Enter to skip): ").strip()
        if not entered:
            return None, False
        directory = _user_path(entered)
        if directory is None:
            return None, False
        if not directory.is_dir():
            print("That directory does not exist or is not a directory.")
            continue
        try:
            return _write_new_file(directory, original, contents, encoding), False
        except OSError as exc:
            print(f"Could not save there: {exc}")


def _user_path(entered):
    entered = entered.strip()
    if len(entered) >= 2 and entered[0] == entered[-1] and entered[0] in "\"'":
        entered = entered[1:-1]
    if not entered:
        return None
    return Path(os.path.expandvars(entered)).expanduser()


def _read_path():
    return _user_path(input("Enter Python file path: "))


def _report(path, findings, repairs, output, analysis_status, desktop_copy):
    errors = sum(item.severity == "error" for item in findings)
    warnings = sum(item.severity == "warning" for item in findings)
    safe = sum(item.category == "SAFE" for item in findings)
    reviews = sum(item.category == "REVIEW" for item in findings)
    blocked = sum(item.category == "BLOCKED" for item in findings)
    rejected = sum("Rejected" in repair["validation"] or "Reverted" in repair["validation"]
                   for repair in repairs)

    print("\nFIXVALE ANALYSIS COMPLETE")
    print(f"File: {path.name}")
    print(f"Analysis status: {analysis_status}")
    print(f"Analysis errors: {errors}")
    print(f"Syntax errors: {sum(item.kind == 'Syntax error' for item in findings)}")
    print(f"Warnings detected: {warnings}")
    print(f"Possible undefined names: {sum(item.kind == 'Possible undefined name' for item in findings)}")
    print(f"Possibly unused imports: {sum(item.kind == 'Possibly unused import' for item in findings)}")
    print(f"Duplicate imports: {sum(item.kind == 'Duplicate import' for item in findings)}")
    print(f"Safe repairs applied: {safe}")
    if safe == 0:
        print("Automatic repairs: none performed")
    print(f"Repairs rejected or reverted: {rejected}")
    print(f"Manual review findings: {reviews}")
    if blocked:
        print(f"Blocked findings: {blocked}")

    for item in findings:
        print(f"\n[{item.category}]")
        print(f"Type: {item.kind}")
        print(f"Line: {item.line if item.line is not None else 'unknown'}")
        print(f"Severity: {item.severity}")
        print(f"Issue: {item.description}")
        print(f"Suggestion: {item.suggestion}")
        print(f"Repair status: {item.status}")
        if item.confidence:
            print(f"Confidence: {item.confidence}")

    for repair in repairs:
        print(f"\n[REPAIR RECORD] Line {repair['line']}")
        print(f"Original: {repair['original']}")
        print(f"Repaired: {repair['repaired']}")
        print(f"Reason: {repair['reason']}")
        print(f"Validation: {repair['validation']}")

    if output:
        if desktop_copy:
            print("\nDesktop copy: created successfully")
        else:
            print("\nDesktop copy: not created; fallback copy saved")
        print("Copy path:")
        print(output)
    else:
        print("\nDesktop copy: not created")
        print("No separate output copy was saved.")


def main():
    print(f"FIXVALE v{VERSION}")
    print("Python Code Analysis & Repair Engine")
    print("Original files are protected.")
    print("Target code is never executed.")
    print("Repairs are saved separately.\n")

    path = _read_path()
    if path is None:
        print("No file path was entered.")
        return 1
    try:
        if not path.exists():
            print("The path does not exist.")
            return 1
        if not path.is_file():
            print("The path does not point to a file.")
            return 1
        if path.suffix.lower() != ".py":
            print("The selected file is not a .py Python file.")
            return 1
        source, encoding = _read_source(path)
    except (OSError, UnicodeError, SyntaxError, LookupError) as exc:
        print(f"Could not read the file: {exc}")
        return 1

    findings, tree = analyze(source)
    if tree is None:
        repairs = []
        analysis_status = "Blocked; source could not be analyzed"
    else:
        _, repairs = apply_safe_repairs(source, findings, tree)
        analysis_status = "Complete; empty file" if not source else "Complete"

    output = None
    desktop_copy = False
    try:
        output, desktop_copy = save_copy(path, source, encoding)
    except (OSError, UnicodeError, LookupError, ValueError) as exc:
        print(f"Could not create a separate copy: {exc}")
    _report(path, findings, repairs, output, analysis_status, desktop_copy)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        raise SystemExit(1)
    except Exception as exc:
        print(f"FIXVALE could not complete safely: {exc}")
        raise SystemExit(1)
