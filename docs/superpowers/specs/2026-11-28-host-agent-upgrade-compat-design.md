# Complete Host Agent upgrade prerequisites

Existing installs need the matching exporter before activation, current audit rotation, and labels that fit the existing import contract.

Stage a matching one-shot exporter against the existing database before applying the Host Agent overlay. Preserve the operator’s existing stack configuration. Verify rotation with the supported provisioning helper. Normalize legacy display labels in the export before encoding and hashing, using the importer’s limit.
