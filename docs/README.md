# anvil documentation

## Start here

1. [Install and quick start](../README.md#install)
2. [Harden a fresh VPS](01_tutorial.md)
3. Optional: [CIS, CrowdSec, drift and rollback](01_next_steps.md)
4. [Find an example by goal](../examples/README.md)
5. [Operations cookbook](03_operations.md): drift, fleets, SSH port moves,
   failure recovery, rollback, backups and debugging

## Understand the safety model

- [Concepts and rollback](02_concepts.md): managed files, commands, backups,
  drift and exactly what rollback does not undo
- [Module catalog](04_modules.md): what each module changes and which files it
  owns

## Reference

- [Configuration](05_configuration.md): every section, field and default
- [Commands](06_commands.md): flags, output and exit codes
- [Module guides](modules/README.md): setup, security and troubleshooting for
  runners, Forgejo, containers, monitoring and coding agents

## Advanced and contributing

- [Plugin authoring](07_plugins.md)
- [Architecture](08_architecture.md)
- [Development](09_development.md)
- [Design documents](design/)
