# Implementation plan for #905

1. Test authors construct temporary filesystem layouts for fresh and legacy installations, invalid permissions, restarts and rotation.
2. The Host Agent selects its durable boundary before opening the log. The deployment helper installs matching rotation rules. Preserve the existing write gates and file checks.
3. Update the operating instructions for path selection, troubleshooting and upgrade safety.
4. Run the affected Go packages with race detection, deployment checks and a disposable Ubuntu exercise.
