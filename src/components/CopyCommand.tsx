"use client";

import { useState } from "react";

interface CopyCommandProps {
  command: string;
  label?: string;
}

export function CopyCommand({ command, label }: CopyCommandProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback
    }
  };

  return (
    <div>
      {label ? <div className="cmd-item-label">{label}</div> : null}
      <div className="cmd-block">
        <code className="cmd-text mono">{command}</code>
        <button
          type="button"
          className="btn btn-ghost"
          onClick={handleCopy}
          aria-label={`复制命令: ${label ?? command}`}
        >
          {copied ? "已复制" : "复制"}
        </button>
      </div>
    </div>
  );
}
