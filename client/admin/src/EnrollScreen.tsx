import { useEffect, useRef, useState } from "react";

import { ApiContractError, ApiError, api } from "./api";
import {
  KEY_NOT_USED,
  decodeCreationOptions,
  encodeAttestation,
  keyNotUsed,
} from "./webauthn";

interface EnrollScreenProps {
  onContinue: () => void;
}

interface Ceremony {
  handle: string;
  options: PublicKeyCredentialCreationOptions;
}

// Shown when the server answered but sent a shape this console rejects.
// Distinct from both the invitation and the security-key messages on purpose:
// blaming either would send the operator hunting the wrong fault (#3005).
const UNREADABLE_RESPONSE =
  "The server's response was not recognized. This console may be out of date.";

export function EnrollScreen({ onContinue }: Readonly<EnrollScreenProps>) {
  const [username, setUsername] = useState("");
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [credentialName, setCredentialName] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [complete, setComplete] = useState(false);
  const [ceremony, setCeremony] = useState<Ceremony | null>(null);
  const busyRef = useRef(false);
  const errorRef = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    if (error) errorRef.current?.focus();
  }, [error]);

  const markBusy = (value: boolean) => {
    busyRef.current = value;
    setBusy(value);
  };

  const clearCredentials = () => {
    setUsername("");
    setToken("");
    setPassword("");
  };

  const createCredential = async (next: Ceremony) => {
    markBusy(true);
    setStatus("Touch your security key");
    setError("");
    try {
      const credential = await navigator.credentials.create({
        publicKey: next.options,
      });
      if (!credential) {
        setError("Security key did not return a credential.");
        return;
      }
      await api.enrollFinish(
        next.handle,
        encodeAttestation(credential as PublicKeyCredential),
        credentialName,
      );
      clearCredentials();
      setCredentialName("");
      setStatus("");
      setComplete(true);
      setCeremony(null);
    } catch (cause) {
      if (keyNotUsed(cause)) {
        setError(KEY_NOT_USED);
        return;
      }
      if (cause instanceof ApiContractError) {
        clearCredentials();
        setCeremony(null);
        setStatus("");
        setError(UNREADABLE_RESPONSE);
        return;
      }
      if (cause instanceof ApiError) {
        clearCredentials();
        setCeremony(null);
        setStatus("");
        setError("Enrollment failed. Check the invitation and try again.");
        return;
      }
      setError("Security-key challenge could not be used. Start again.");
    } finally {
      markBusy(false);
    }
  };

  const begin = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busyRef.current) return;
    markBusy(true);
    setError("");
    // Keep username verbatim (legacy usernames may contain spaces). Trim only
    // the 64-hex enrollment token to tolerate terminal copy-paste whitespace.
    const submittedUsername = username;
    const submittedToken = token.trim();
    const submittedPassword = password;
    try {
      const response = await api.enrollBegin(
        submittedUsername,
        submittedPassword,
        submittedToken,
      );
      // The single-use token is consumed at begin; clear credentials before
      // starting WebAuthn so secrets leave state while ceremony supports retry.
      clearCredentials();
      const next = {
        handle: response.handle,
        options: decodeCreationOptions(response.publicKey),
      };
      setCeremony(next);
      await createCredential(next);
    } catch (cause) {
      clearCredentials();
      setCeremony(null);
      setStatus("");
      if (cause instanceof ApiContractError) {
        setError(UNREADABLE_RESPONSE);
      } else if (cause instanceof ApiError) {
        setError("Enrollment failed. Check the invitation and try again.");
      } else {
        setError("Security-key challenge could not be used. Start again.");
      }
      markBusy(false);
    }
  };

  return (
    <section aria-labelledby="enrollment-title" className="auth-panel">
      <h1 id="enrollment-title">Enroll administrator</h1>
      {complete ? (
        <>
          <h2>Security key enrolled</h2>
          <p>Use Continue to the Admin Portal when you are ready.</p>
          <button type="button" onClick={onContinue}>
            Continue to Admin Portal
          </button>
        </>
      ) : (
        <>
          {error ? (
            <p ref={errorRef} role="alert" className="form-error" tabIndex={-1}>
              {error}
            </p>
          ) : null}
          {status ? <output className="form-status">{status}</output> : null}
          <form onSubmit={begin}>
            <label htmlFor="enroll-username">Username</label>
            <input
              id="enroll-username"
              autoComplete="off"
              disabled={busy}
              spellCheck={false}
              value={username}
              onChange={(event) => setUsername(event.currentTarget.value)}
            />
            <label htmlFor="enroll-token">Enrollment token</label>
            <input
              id="enroll-token"
              autoComplete="off"
              disabled={busy}
              spellCheck={false}
              type="password"
              value={token}
              onChange={(event) => setToken(event.currentTarget.value)}
            />
            <label htmlFor="enroll-password">Password</label>
            <input
              id="enroll-password"
              autoComplete="current-password"
              disabled={busy}
              type="password"
              value={password}
              onChange={(event) => setPassword(event.currentTarget.value)}
            />
            <label htmlFor="credential-name">Credential name</label>
            <input
              id="credential-name"
              autoComplete="off"
              disabled={busy}
              value={credentialName}
              onChange={(event) => setCredentialName(event.currentTarget.value)}
            />
            <button
              disabled={
                busy ||
                !username ||
                !token.trim() ||
                !password ||
                !credentialName
              }
              type="submit"
            >
              {busy ? "Enrolling" : "Enroll security key"}
            </button>
          </form>
          {ceremony && !busy ? (
            <button
              type="button"
              onClick={() => {
                if (busyRef.current) return;
                void createCredential(ceremony);
              }}
            >
              Try again
            </button>
          ) : null}
        </>
      )}
    </section>
  );
}
