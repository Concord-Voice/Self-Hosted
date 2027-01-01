import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { RecoveryApp } from "./RecoveryApp";
import "./styles.css";

const container = document.getElementById("root");
if (container !== null) {
  createRoot(container).render(
    <StrictMode>
      <RecoveryApp />
    </StrictMode>,
  );
}
