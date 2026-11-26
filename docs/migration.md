# Migrating between releases

Each section lists the changes a consumer such as Saba or surf must make when it moves its pin past the release that carries them.

## Budgets, owned and hpack (plan 019)

Resource scopes and the allocator that charges them are now one package, and two packages left the directories they had no tie to. Behaviour is unchanged.

### Imports

| Old import | New import |
| --- | --- |
| `shared:async/sync/budget` (usually aliased `budget`, `scopes` or `resources`) | `import "shared:async/budget"` |
| `shared:async/mem/budget` (usually aliased `charged`) | `import "shared:async/budget"` |
| `shared:async/mem/owned` | `import "shared:async/owned"` |
| `shared:async/http/v2/hpack` | `import "shared:async/http/hpack"` |

A file that imported both budget packages keeps one import. Drop the aliases: calls become `budget.X`.

### Renamed names

Only the allocator side (the former `mem/budget`) changes names, where the two packages declared the same one. Every other name keeps its name.

| Old (`mem/budget`) | New (`budget`) |
| --- | --- |
| `Error` | `Allocator_Error` |
| `Error_Kind` | `Allocator_Error_Kind` |
| `release` (releases a `Binding`) | `binding_release` |

The scope side's `budget.Error` and `budget.release` (which releases a `Lease`) are unchanged.

### Mechanical rewrite

Apply these replacements in this order; the order matters, because the later, shorter patterns would otherwise catch the renamed names first:

1. `charged.Error_Kind` → `budget.Allocator_Error_Kind`
2. `charged.Error` → `budget.Allocator_Error`
3. `charged.release(` → `budget.binding_release(`
4. `charged.` → `budget.`
5. `scopes.` → `budget.` and `resources.` → `budget.` for calls into the scope package

For example, with BSD or macOS `sed` (use `sed -i` on GNU):

```sh
sed -i '' -E \
  -e 's/(^|[^.[:alnum:]_])charged\.Error_Kind/\1budget.Allocator_Error_Kind/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.Error([^[:alnum:]_]|$)/\1budget.Allocator_Error\2/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.release\(/\1budget.binding_release(/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.([[:alpha:]_])/\1budget.\2/g' \
  -e 's/(^|[^.[:alnum:]_])scopes\.([[:alpha:]_])/\1budget.\2/g' \
  FILES
```

Rewrite the import lines by hand. Beware:

- `resources.` also matches struct fields and variables named `resources` (`pool.resources`, `resources._scope`); replace it only where `resources` is the import alias.
- A parameter or local named `charged` or `scopes` matches too; check each hit that is not a package call.
- A local named `budget` now shadows the package: a function that declares one cannot call `budget.X` after it. Rename the local.
- `charged.release` used as a procedure value, without the `(`, needs the rename as well.

### Private fields

Fields that start with `_` are private and may change without notice. A consumer that reads one, such as the `_node` of a `Scope` or `Lease` (found as `charged._node` in the usage survey for this change) or the `_state` of a `Binding`, must stop. To ask whether a scope refers to a scope node, use `budget.managed(scope)`.
