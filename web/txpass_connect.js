import { app } from "../../scripts/app.js";
import { api } from "../../scripts/api.js";

const MANAGE_AGENTS_URL = "https://txpass.app/account";

function isSafeHttpsUrl(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === "https:" && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function formatTimeLeft(expiresAt) {
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) return "";
  const remaining = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
  if (remaining <= 0) return "expired";
  const mins = Math.floor(remaining / 60);
  const secs = remaining % 60;
  if (mins > 0) return `${mins}m ${secs}s left`;
  return `${secs}s left`;
}

function makeButton(label, { primary = false, danger = false, onClick } = {}) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = label;
  btn.style.cssText = [
    "padding: 4px 10px",
    "border-radius: 4px",
    "font-size: 12px",
    "line-height: 1.3",
    "cursor: pointer",
    "border: 1px solid " + (danger ? "#a83a3a" : primary ? "#3b82f6" : "#555"),
    "background: " + (danger ? "#5c2020" : primary ? "#2563eb" : "#2f2f35"),
    "color: #f3f4f6",
    "white-space: nowrap",
  ].join("; ");
  btn.addEventListener("click", (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    if (onClick) onClick();
  });
  return btn;
}

async function postTxpass(path, payload) {
  const resp = await api.fetchApi(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!data || typeof data !== "object") {
    return {
      state: "unreachable",
      approval_url: null,
      user_code: null,
      expires_at: null,
      interval: null,
      docs_url: null,
      message: `Unexpected response (HTTP ${resp.status}).`,
    };
  }
  return data;
}

function attachTxpassPanel(node) {
  const root = document.createElement("div");
  root.className = "txpass-connect-panel";
  root.style.cssText = [
    "box-sizing: border-box",
    "width: 100%",
    "padding: 8px 10px",
    "border-radius: 6px",
    "background: #1e1e24",
    "border: 1px solid #3a3a44",
    "color: #e5e7eb",
    "font-family: system-ui, -apple-system, sans-serif",
    "font-size: 12px",
    "display: flex",
    "flex-direction: column",
    "gap: 6px",
    "overflow: hidden",
  ].join("; ");

  const pickerRow = document.createElement("div");
  pickerRow.className = "txpass-picker-row";
  pickerRow.style.cssText = "display: flex; gap: 6px; align-items: center;";
  const pickerLabel = document.createElement("span");
  pickerLabel.textContent = "Product";
  pickerLabel.style.cssText = "color: #9ca3af; white-space: nowrap;";
  const picker = document.createElement("select");
  picker.className = "txpass-product-picker";
  picker.setAttribute("aria-label", "Choose a Txpass product");
  picker.title = "Choose a product, or type its slug in the product field above";
  picker.style.cssText = [
    "flex: 1 1 auto",
    "min-width: 0",
    "padding: 3px 6px",
    "border-radius: 4px",
    "border: 1px solid #444",
    "background: #131318",
    "color: #e5e7eb",
    "font-size: 12px",
  ].join("; ");
  pickerRow.appendChild(pickerLabel);
  pickerRow.appendChild(picker);
  root.appendChild(pickerRow);

  const pickerNote = document.createElement("div");
  pickerNote.className = "txpass-picker-note";
  pickerNote.style.cssText = "display: none; color: #9ca3af; font-size: 11px; line-height: 1.35;";
  root.appendChild(pickerNote);

  const statusLine = document.createElement("div");
  statusLine.className = "txpass-status-line";
  statusLine.style.cssText = "font-weight: 600; line-height: 1.35; word-break: break-word;";
  root.appendChild(statusLine);

  const linkRow = document.createElement("div");
  linkRow.className = "txpass-link-row";
  linkRow.style.cssText = "display: none; flex-direction: column; gap: 4px;";
  const linkInput = document.createElement("input");
  linkInput.type = "text";
  linkInput.readOnly = true;
  linkInput.setAttribute("aria-label", "Txpass approval link");
  linkInput.style.cssText = [
    "width: 100%",
    "box-sizing: border-box",
    "padding: 3px 6px",
    "border-radius: 4px",
    "border: 1px solid #444",
    "background: #131318",
    "color: #d1d5db",
    "font-family: ui-monospace, SFMono-Regular, Menlo, monospace",
    "font-size: 11px",
  ].join("; ");
  linkInput.addEventListener("focus", () => linkInput.select());
  linkRow.appendChild(linkInput);
  root.appendChild(linkRow);

  const confirmRow = document.createElement("div");
  confirmRow.className = "txpass-confirm-row";
  confirmRow.style.cssText = [
    "display: none",
    "flex-direction: column",
    "gap: 6px",
    "padding: 6px 8px",
    "border-radius: 4px",
    "background: #2b1d1d",
    "border: 1px solid #7f2d2d",
    "font-size: 11px",
    "line-height: 1.35",
  ].join("; ");
  root.appendChild(confirmRow);

  const controlsRow = document.createElement("div");
  controlsRow.className = "txpass-controls-row";
  controlsRow.style.cssText = "display: flex; flex-wrap: wrap; gap: 6px; align-items: center;";
  root.appendChild(controlsRow);

  const widget = node.addDOMWidget("txpass_panel", "custom", root, {
    serialize: false,
    hideOnZoom: false,
  });
  if (widget) {
    widget.computeSize = (width) => {
      const base = currentStatus.state === "pending" ? 132 : confirmingReset ? 128 : 88;
      const h = base + 30 + (pickerNote.style.display === "none" ? 0 : 18);
      return [Math.max(width || 340, 320), h];
    };
  }

  let disposed = false;
  let busy = false;
  let confirmingReset = false;
  let lastAction = "status";
  let pollTimer = null;
  let countdownTimer = null;
  let debounceTimer = null;
  let reqSeq = 0;
  let pickerProducts = [];
  let pickerLoading = false;

  let currentStatus = {
    state: "not_connected",
    approval_url: null,
    user_code: null,
    expires_at: null,
    interval: null,
    docs_url: null,
    message: "Not connected",
  };

  function setProductWidget(slug) {
    const w = (node.widgets || []).find((item) => item && item.name === "product");
    if (!w) return;
    w.value = slug;
    if (typeof w.callback === "function") {
      w.callback(slug, app.canvas, node);
    } else {
      scheduleInputRefresh();
    }
    node.setDirtyCanvas?.(true, true);
  }

  function renderPicker() {
    const current = getInputs().product;
    picker.textContent = "";
    const addOption = (value, text) => {
      const opt = document.createElement("option");
      opt.value = value;
      opt.textContent = text;
      picker.appendChild(opt);
    };

    const known = pickerProducts.some((item) => item.slug === current);
    if (!current) {
      addOption("", pickerProducts.length ? "Choose a product\u2026" : "Choose a product, or type its slug");
    } else if (!known) {
      addOption(current, current + " (typed)");
    }
    for (const item of pickerProducts) {
      const text = item.name && item.name !== item.slug ? item.name + " (" + item.slug + ")" : item.slug;
      addOption(item.slug, text);
    }
    picker.value = current || "";
    picker.disabled = pickerLoading && pickerProducts.length === 0;
  }

  async function loadProducts() {
    if (disposed || pickerLoading) return;
    pickerLoading = true;
    renderPicker();
    try {
      const data = await postTxpass("/txpass/products", {});
      if (disposed) return;
      const list = Array.isArray(data.products) ? data.products : [];
      pickerProducts = list
        .filter((item) => item && typeof item.slug === "string" && item.slug)
        .map((item) => ({
          slug: item.slug,
          name: typeof item.name === "string" && item.name ? item.name : item.slug,
        }));
      const note = typeof data.message === "string" ? data.message : "";
      pickerNote.textContent = pickerProducts.length ? "" : note;
      pickerNote.style.display = pickerNote.textContent ? "block" : "none";
    } catch {
      if (disposed) return;
      pickerProducts = [];
      pickerNote.textContent = "Could not load the product list. Type the product slug instead.";
      pickerNote.style.display = "block";
    } finally {
      pickerLoading = false;
      if (!disposed) {
        renderPicker();
        render();
      }
    }
  }

  picker.addEventListener("pointerdown", (ev) => ev.stopPropagation());
  picker.addEventListener("mousedown", (ev) => ev.stopPropagation());
  picker.addEventListener("change", (ev) => {
    ev.stopPropagation();
    const slug = String(picker.value || "").trim();
    if (!slug || slug === getInputs().product) return;
    setProductWidget(slug);
  });

  function getWidgetValue(name, fallback = "") {
    const w = (node.widgets || []).find((item) => item && item.name === name);
    if (!w || w.value === undefined || w.value === null) return fallback;
    return String(w.value).trim();
  }

  function getInputs() {
    return {
      product: getWidgetValue("product", ""),
      profile: getWidgetValue("profile", "default") || "default",
      label: getWidgetValue("label", ""),
    };
  }

  function clearTimers() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (countdownTimer !== null) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
  }

  function updatePendingLine() {
    if (currentStatus.state !== "pending") return;
    const parts = ["Waiting for approval"];
    if (currentStatus.user_code) parts.push(`code ${currentStatus.user_code}`);
    const left = formatTimeLeft(currentStatus.expires_at);
    if (left) parts.push(left);
    statusLine.textContent = parts.join(" · ");
    statusLine.style.color = "#fbbf24";

    if (
      typeof currentStatus.expires_at === "number" &&
      Date.now() / 1000 >= currentStatus.expires_at
    ) {
      clearTimers();
      refreshStatus();
    }
  }

  function schedulePolling() {
    clearTimers();
    if (disposed || currentStatus.state !== "pending") return;
    if (
      typeof currentStatus.expires_at === "number" &&
      Date.now() / 1000 >= currentStatus.expires_at
    ) {
      return;
    }
    countdownTimer = setInterval(updatePendingLine, 1000);
    if (document.visibilityState !== "visible") return;
    const intervalSecs = Math.max(1, Number(currentStatus.interval) || 3);
    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (!disposed && currentStatus.state === "pending" && document.visibilityState === "visible") {
        refreshStatus({ silent: true });
      }
    }, intervalSecs * 1000);
  }

  function openExternal(url) {
    if (!isSafeHttpsUrl(url)) return;
    window.open(url, "_blank", "noopener,noreferrer");
  }

  function render() {
    renderPicker();
    controlsRow.textContent = "";
    confirmRow.textContent = "";
    confirmRow.style.display = "none";
    linkRow.style.display = "none";

    const { product } = getInputs();
    if (!product) {
      statusLine.textContent = "Not connected · choose a product or enter its slug";
      statusLine.style.color = "#9ca3af";
      const connectBtn = makeButton("Connect", { primary: true });
      connectBtn.disabled = true;
      connectBtn.style.opacity = "0.5";
      connectBtn.style.cursor = "not-allowed";
      controlsRow.appendChild(connectBtn);
      return;
    }

    const st = currentStatus.state || "not_connected";
    const docsUrl = isSafeHttpsUrl(currentStatus.docs_url) ? currentStatus.docs_url : null;
    const approvalUrl = isSafeHttpsUrl(currentStatus.approval_url) ? currentStatus.approval_url : null;

    if (st === "ready") {
      statusLine.textContent = "Connected ✓";
      statusLine.style.color = "#4ade80";

      controlsRow.appendChild(
        makeButton("Manage agents", {
          onClick: () => openExternal(MANAGE_AGENTS_URL),
        })
      );
      controlsRow.appendChild(
        makeButton("Reset", {
          danger: true,
          onClick: () => {
            confirmingReset = true;
            render();
          },
        })
      );

      if (confirmingReset) {
        confirmRow.style.display = "flex";
        const warn = document.createElement("div");
        warn.textContent =
          "Forget this connection, pending request, and pinned identity on this machine? Your key is kept. This does not remove the agent in Txpass.";
        confirmRow.appendChild(warn);

        const btnWrap = document.createElement("div");
        btnWrap.style.cssText = "display: flex; gap: 6px;";
        btnWrap.appendChild(
          makeButton("Confirm reset", {
            danger: true,
            onClick: () => doReset(),
          })
        );
        btnWrap.appendChild(
          makeButton("Cancel", {
            onClick: () => {
              confirmingReset = false;
              render();
            },
          })
        );
        confirmRow.appendChild(btnWrap);
      }
    } else if (st === "pending") {
      updatePendingLine();
      if (approvalUrl) {
        linkInput.value = approvalUrl;
        linkRow.style.display = "flex";

        controlsRow.appendChild(
          makeButton("Approve", {
            primary: true,
            onClick: () => openExternal(approvalUrl),
          })
        );

        const copyBtn = makeButton("Copy link", {
          onClick: async () => {
            let copied = false;
            if (navigator.clipboard && navigator.clipboard.writeText) {
              try {
                await navigator.clipboard.writeText(approvalUrl);
                copied = true;
              } catch {
                copied = false;
              }
            }
            if (!copied) {
              linkInput.focus();
              linkInput.select();
              try {
                copied = document.execCommand("copy");
              } catch {
                copied = false;
              }
            }
            copyBtn.textContent = copied ? "Copied!" : "Select link above";
            setTimeout(() => {
              if (!disposed) copyBtn.textContent = "Copy link";
            }, 1800);
          },
        });
        controlsRow.appendChild(copyBtn);
      }
      if (docsUrl) {
        controlsRow.appendChild(
          makeButton("Setup help", {
            onClick: () => openExternal(docsUrl),
          })
        );
      }
    } else if (st === "removed") {
      statusLine.textContent = "Removed in Txpass";
      statusLine.style.color = "#f87171";
      controlsRow.appendChild(
        makeButton("Connect", {
          primary: true,
          onClick: () => doConnect(),
        })
      );
      if (docsUrl) {
        controlsRow.appendChild(
          makeButton("Setup help", {
            onClick: () => openExternal(docsUrl),
          })
        );
      }
    } else if (st === "denied" || st === "expired") {
      statusLine.textContent = currentStatus.message || (st === "denied" ? "Request denied" : "Request expired");
      statusLine.style.color = "#f87171";
      controlsRow.appendChild(
        makeButton("Connect", {
          primary: true,
          onClick: () => doConnect(),
        })
      );
      if (docsUrl) {
        controlsRow.appendChild(
          makeButton("Setup help", {
            onClick: () => openExternal(docsUrl),
          })
        );
      }
    } else if (st === "unreachable" || st === "error") {
      statusLine.textContent = currentStatus.message || "Could not reach Txpass.";
      statusLine.style.color = "#f87171";
      controlsRow.appendChild(
        makeButton("Try again", {
          primary: true,
          onClick: () => (lastAction === "connect" ? doConnect() : refreshStatus()),
        })
      );
      if (docsUrl) {
        controlsRow.appendChild(
          makeButton("Setup help", {
            onClick: () => openExternal(docsUrl),
          })
        );
      }
    } else {
      statusLine.textContent = currentStatus.message && currentStatus.message !== "Not connected."
        ? `Not connected · ${currentStatus.message}`
        : "Not connected";
      statusLine.style.color = "#d1d5db";
      controlsRow.appendChild(
        makeButton("Connect", {
          primary: true,
          onClick: () => doConnect(),
        })
      );
      if (docsUrl) {
        controlsRow.appendChild(
          makeButton("Setup help", {
            onClick: () => openExternal(docsUrl),
          })
        );
      }
    }

    if (busy) {
      for (const b of controlsRow.querySelectorAll("button")) {
        b.disabled = true;
        b.style.opacity = "0.6";
      }
    }

    node.setDirtyCanvas?.(true, true);
  }

  async function refreshStatus({ silent = false } = {}) {
    if (disposed) return;
    const { product, profile } = getInputs();
    if (!product) {
      clearTimers();
      confirmingReset = false;
      currentStatus = {
        state: "not_connected",
        approval_url: null,
        user_code: null,
        expires_at: null,
        interval: null,
        docs_url: null,
        message: "Not connected",
      };
      render();
      return;
    }

    lastAction = "status";
    const mySeq = ++reqSeq;
    if (!silent) {
      busy = true;
      render();
    }
    try {
      const data = await postTxpass("/txpass/status", { product, profile });
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = data;
      if (currentStatus.state !== "ready") confirmingReset = false;
    } catch {
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = {
        ...currentStatus,
        state: "unreachable",
        message: "Could not reach local ComfyUI server.",
      };
    } finally {
      if (!disposed && mySeq === reqSeq) {
        busy = false;
        render();
        schedulePolling();
      }
    }
  }

  async function doConnect() {
    if (disposed) return;
    const { product, profile, label } = getInputs();
    if (!product) return;

    lastAction = "connect";
    confirmingReset = false;
    clearTimers();
    const mySeq = ++reqSeq;
    busy = true;
    statusLine.textContent = "Starting connect request…";
    statusLine.style.color = "#93c5fd";
    render();
    try {
      const data = await postTxpass("/txpass/connect", { product, profile, label });
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = data;
    } catch {
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = {
        ...currentStatus,
        state: "unreachable",
        message: "Could not reach local ComfyUI server.",
      };
    } finally {
      if (!disposed && mySeq === reqSeq) {
        busy = false;
        render();
        schedulePolling();
      }
    }
  }

  async function doReset() {
    if (disposed) return;
    const { product, profile } = getInputs();
    if (!product) return;

    confirmingReset = false;
    clearTimers();
    const mySeq = ++reqSeq;
    busy = true;
    render();
    try {
      const data = await postTxpass("/txpass/reset", { product, profile });
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = data;
    } catch {
      if (disposed || mySeq !== reqSeq) return;
      currentStatus = {
        ...currentStatus,
        state: "unreachable",
        message: "Could not reset connection on local ComfyUI server.",
      };
    } finally {
      if (!disposed && mySeq === reqSeq) {
        busy = false;
        render();
      }
    }
  }

  function scheduleInputRefresh() {
    clearTimers();
    confirmingReset = false;
    if (debounceTimer !== null) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      refreshStatus();
    }, 250);
  }

  for (const wName of ["product", "profile"]) {
    const w = (node.widgets || []).find((item) => item && item.name === wName);
    if (w) {
      const origCb = w.callback;
      w.callback = function (...args) {
        const result = origCb ? origCb.apply(this, args) : undefined;
        scheduleInputRefresh();
        return result;
      };
    }
  }

  const onVisibilityChange = () => {
    if (disposed) return;
    if (currentStatus.state !== "pending") return;
    if (document.visibilityState === "visible") {
      refreshStatus({ silent: true });
    } else {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    }
  };
  document.addEventListener("visibilitychange", onVisibilityChange);

  const onExecutionEvent = () => {
    if (disposed) return;
    if (getInputs().product) {
      refreshStatus({ silent: true });
    }
  };
  api.addEventListener("executed", onExecutionEvent);
  api.addEventListener("execution_error", onExecutionEvent);
  api.addEventListener("execution_success", onExecutionEvent);

  const origOnConfigure = node.onConfigure;
  node.onConfigure = function (...args) {
    const r = origOnConfigure ? origOnConfigure.apply(this, args) : undefined;
    scheduleInputRefresh();
    return r;
  };

  const origOnRemoved = node.onRemoved;
  node.onRemoved = function (...args) {
    disposed = true;
    clearTimers();
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    document.removeEventListener("visibilitychange", onVisibilityChange);
    api.removeEventListener("executed", onExecutionEvent);
    api.removeEventListener("execution_error", onExecutionEvent);
    api.removeEventListener("execution_success", onExecutionEvent);
    return origOnRemoved ? origOnRemoved.apply(this, args) : undefined;
  };

  if (node.size && (node.size[0] < 360 || node.size[1] < 240)) {
    node.setSize?.([Math.max(node.size[0], 360), Math.max(node.size[1], 240)]);
  }

  render();
  refreshStatus({ silent: true });
  loadProducts();
}

app.registerExtension({
  name: "Txpass.ConnectAgent",
  async beforeRegisterNodeDef(nodeType, nodeData) {
    if (nodeData.name !== "TxpassConnectAgent") return;
    const origOnNodeCreated = nodeType.prototype.onNodeCreated;
    nodeType.prototype.onNodeCreated = function (...args) {
      const r = origOnNodeCreated ? origOnNodeCreated.apply(this, args) : undefined;
      attachTxpassPanel(this);
      return r;
    };
  },
});
