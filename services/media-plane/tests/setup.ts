import { vi, beforeAll, afterAll, beforeEach } from 'vitest';

// Keep unit tests explicitly in test mode so config's fail-closed default
// (production when ENVIRONMENT is unset) only triggers in tests that clear it.
if (!process.env.ENVIRONMENT) {
  process.env.ENVIRONMENT = 'test';
}

let processExitSpy: ReturnType<typeof vi.spyOn> | undefined;

// Prevent process.exit() from killing the test runner
beforeAll(() => {
  processExitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
});

afterAll(() => {
  processExitSpy?.mockRestore();
});

// Reset mocks between tests
beforeEach(() => {
  vi.clearAllMocks();
});
