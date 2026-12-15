import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import "./styles.css";

const root = document.getElementById("raiz");
if (root === null) {
  throw new Error("elemento raiz em falta");
}
createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
