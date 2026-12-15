import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules"] },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: {
      globals: globals.browser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Sinks de XSS proibidos: o React escapa tudo o resto por omissão.
      "no-restricted-properties": [
        "error",
        { property: "innerHTML", message: "Proibido: sink de XSS." },
        { property: "outerHTML", message: "Proibido: sink de XSS." },
        { property: "insertAdjacentHTML", message: "Proibido: sink de XSS." },
        { object: "document", property: "write", message: "Proibido: sink de XSS." },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Proibido: sink de XSS.",
        },
        {
          selector: "JSXAttribute[name.name='style']",
          message: "Sem estilos inline (CSP style-src 'self'): use classes.",
        },
      ],
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
    },
  },
  {
    // Os testes usam URL javascript: de propósito, para provar que são recusados.
    files: ["**/*.test.{ts,tsx}"],
    rules: { "no-script-url": "off" },
  },
  {
    files: ["eslint.config.js"],
    extends: [tseslint.configs.disableTypeChecked],
  },
);
