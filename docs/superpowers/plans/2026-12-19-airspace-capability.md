# Airspace capability flag — plan

1. Add a failing unit test that requires `features.airspaceSupported` to be a present
   JSON boolean set to true, for both instance types.
2. Add `AirspaceSupported` to `FeaturesInfo` (not omitempty) and set it to true.
3. Document the key in `docs/api/openapi.yaml` and add a changelog entry.
4. Run `go test ./internal/servercapabilities/ -run TestGetCapabilities`.
