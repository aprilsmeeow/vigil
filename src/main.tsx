import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

const syncHidden = () => {
  document.documentElement.classList.toggle("vigil-hidden", document.hidden);
};
document.addEventListener("visibilitychange", syncHidden);
syncHidden();
