(() => {
  const els = {
    adapterMeta: document.getElementById("adapterMeta"),
    driverBadge: document.getElementById("driverBadge"),
    alertBanner: document.getElementById("alertBanner"),
    autoStartBtn: document.getElementById("autoStartBtn"),
    monitorBtn: document.getElementById("monitorBtn"),
    scanBtn: document.getElementById("scanBtn"),
    restoreAllBtn: document.getElementById("restoreAllBtn"),
    profilesList: document.getElementById("profilesList"),
    newProfileInput: document.getElementById("newProfileInput"),
    createProfileBtn: document.getElementById("createProfileBtn"),
    deleteProfileBtn: document.getElementById("deleteProfileBtn"),
    kpiDevices: document.getElementById("kpiDevices"),
    kpiActive: document.getElementById("kpiActive"),
    kpiDown: document.getElementById("kpiDown"),
    kpiUp: document.getElementById("kpiUp"),
    statusHint: document.getElementById("statusHint"),
    devicesBody: document.getElementById("devicesBody"),
    toast: document.getElementById("toast"),
  };

  const typeIcons = {
    Phone: "📱",
    Tablet: "📲",
    PC: "💻",
    TV: "📺",
    Router: "🌐",
    Console: "🎮",
    Printer: "🖨️",
    IoT: "🔌",
    Device: "🔹",
  };

  let latestDevices = [];
  let latestStatus = null;
  let lastProfilesSig = "";
  let rowMap = new Map();
  let toastTimer = null;

  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 3000);
  }

  function formatRate(bps) {
    if (!bps || bps <= 0) return "0 KB/s";
    const kbps = bps / 1024;
    if (kbps >= 1024) return `${(kbps / 1024).toFixed(2)} MB/s`;
    return `${kbps.toFixed(1)} KB/s`;
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 KB";
    const kb = bytes / 1024;
    if (kb < 1024) return `${kb.toFixed(0)} KB`;
    const mb = kb / 1024;
    if (mb < 1024) return `${mb.toFixed(1)} MB`;
    return `${(mb / 1024).toFixed(2)} GB`;
  }

  function meterPct(bps) {
    if (!bps || bps <= 0) return 0;
    const mbps = bps / (1024 * 1024);
    return Math.min(100, Math.max(4, Math.round((mbps / 10) * 100)));
  }

  async function api(path, method = "GET", body = null) {
    const opts = { method, headers: {} };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function renderProfiles(st) {
    const profs = st.profiles || [];
    const sig = JSON.stringify({ activeProfile: st.activeProfile || "", profs });
    if (sig === lastProfilesSig) return;
    lastProfilesSig = sig;

    els.profilesList.innerHTML = "";
    if (!st.activeProfile) {
      const pausedBadge = document.createElement("span");
      pausedBadge.className = "badge badge-warn";
      pausedBadge.textContent = "Paused";
      els.profilesList.appendChild(pausedBadge);
    }

    for (const p of profs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `profile-pill${p.active ? " active" : ""}`;
      btn.innerHTML = `<span></span><span class="profile-count">${p.ruleCount}</span>`;
      btn.firstChild.textContent = p.name;
      btn.addEventListener("click", async () => {
        try {
          await api("/api/profiles/activate", "POST", { name: p.name });
          showToast(`Profile "${p.name}" activated`);
        } catch (err) {
          showToast(err.message);
        }
      });
      els.profilesList.appendChild(btn);
    }

    const canDelete = st.activeProfile && st.activeProfile.toLowerCase() !== "default";
    els.deleteProfileBtn.classList.toggle("hidden", !canDelete);
  }

  function renderStatus(st) {
    if (!st) return;
    latestStatus = st;
    if (st.adapterName) {
      els.adapterMeta.textContent =
        `${st.adapterName} (${st.localIP}) • Gateway: ${st.gatewayIP || "None"} • Subnet: ${st.cidr || "-"}`;
    } else {
      els.adapterMeta.textContent = "No active adapter selected";
    }

    if (st.driver && st.driver.available) {
      els.driverBadge.textContent = `Driver: ${st.driver.name}`;
      els.driverBadge.className = st.driver.isLegacy ? "badge badge-warn" : "badge badge-ok";
    } else {
      els.driverBadge.textContent = "Driver: Missing";
      els.driverBadge.className = "badge badge-danger";
    }

    els.autoStartBtn.disabled = !st.isAdmin;
    els.autoStartBtn.title = st.isAdmin ? "Toggle silent startup in background tray at Windows logon" : "Launch as Administrator to configure Windows startup";
    els.autoStartBtn.textContent = st.autoStart ? "Start with Windows: ON" : "Start with Windows: OFF";
    els.autoStartBtn.className = st.autoStart ? "btn btn-success" : "btn btn-secondary";

    els.monitorBtn.disabled = !st.ready;
    els.monitorBtn.textContent = st.monitoringAll ? "Monitor All: ON" : "Monitor All: OFF";
    els.monitorBtn.className = st.monitoringAll ? "btn btn-success" : "btn btn-secondary";

    els.scanBtn.disabled = !!st.scanning;
    els.scanBtn.textContent = st.scanning ? "Scanning..." : "Scan Network";

    if (st.startupError) {
      els.alertBanner.className = "alert alert-error";
      els.alertBanner.textContent = st.startupError;
      els.alertBanner.classList.remove("hidden");
    } else if (st.driver && st.driver.isLegacy) {
      els.alertBanner.className = "alert alert-warn";
      els.alertBanner.innerHTML =
        `Running on legacy <strong>WinPcap 4.1.x</strong>. For best Windows 11 stability and speed accuracy, uninstall WinPcap 4.1.3 and install <a href="https://npcap.com" target="_blank" rel="noreferrer">Npcap</a>.`;
      els.alertBanner.classList.remove("hidden");
    } else {
      els.alertBanner.classList.add("hidden");
    }

    els.kpiActive.textContent = String(st.activeRuleCount || 0);
    renderProfiles(st);
  }

  function buildRow(dev) {
    const tr = document.createElement("tr");
    tr.dataset.mac = dev.mac;

    const editable = !dev.isHost && !dev.isGateway;

    tr.innerHTML = `
      <td>
        <input class="device-name-input" type="text" placeholder="Set nickname..." data-role="nick" />
        <div class="device-model" data-role="model"></div>
        <div class="device-sub" data-role="vendorHost"></div>
        <div class="badges-row" data-role="badges"></div>
      </td>
      <td class="mono">
        <div data-role="ip"></div>
        <div class="muted" data-role="mac"></div>
      </td>
      <td>
        <div class="mono" data-role="dlLive">0 KB/s</div>
        <div class="meter-bar"><div class="meter-fill-dl" data-role="dlBar" style="width:0%"></div></div>
        <div class="usage-total" data-role="dlTotal">Total: 0 KB</div>
      </td>
      <td>
        <div class="mono" data-role="ulLive">0 KB/s</div>
        <div class="meter-bar"><div class="meter-fill-ul" data-role="ulBar" style="width:0%"></div></div>
        <div class="usage-total" data-role="ulTotal">Total: 0 KB</div>
      </td>
      <td>
        ${editable ? `
          <input class="limit-input" type="number" min="0" step="10" placeholder="0 = ∞" data-role="dlLimit" />
          <div class="presets">
            <button class="preset-btn" type="button" data-dl="256">256</button>
            <button class="preset-btn" type="button" data-dl="512">512</button>
            <button class="preset-btn" type="button" data-dl="1024">1M</button>
            <button class="preset-btn" type="button" data-dl="0">∞</button>
          </div>
        ` : `<span class="muted">—</span>`}
      </td>
      <td>
        ${editable ? `
          <input class="limit-input" type="number" min="0" step="10" placeholder="0 = ∞" data-role="ulLimit" />
          <div class="presets">
            <button class="preset-btn" type="button" data-ul="128">128</button>
            <button class="preset-btn" type="button" data-ul="512">512</button>
            <button class="preset-btn" type="button" data-ul="0">∞</button>
          </div>
        ` : `<span class="muted">—</span>`}
      </td>
      <td>
        ${editable ? `
          <div class="controls-cell">
            <button class="btn btn-sm btn-primary" type="button" data-action="apply">Apply</button>
            <button class="btn btn-sm btn-danger" type="button" data-action="block">Block</button>
          </div>
        ` : `<span class="muted">Protected</span>`}
      </td>
    `;

    const nickInput = tr.querySelector('[data-role="nick"]');
    nickInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") nickInput.blur();
    });
    nickInput.addEventListener("blur", async () => {
      const val = nickInput.value.trim();
      const current = latestDevices.find((d) => d.mac === dev.mac);
      if (current && val === (current.nickname || "")) return;
      try {
        await api(`/api/devices/${encodeURIComponent(dev.mac)}`, "PUT", { nickname: val });
        showToast("Nickname saved");
      } catch (err) {
        showToast(err.message);
      }
    });

    if (editable) {
      const dlInput = tr.querySelector('[data-role="dlLimit"]');
      const ulInput = tr.querySelector('[data-role="ulLimit"]');
      const applyBtn = tr.querySelector('[data-action="apply"]');
      const blockBtn = tr.querySelector('[data-action="block"]');

      const applyLimits = async () => {
        const dl = Math.max(0, parseInt(dlInput.value || "0", 10) || 0);
        const ul = Math.max(0, parseInt(ulInput.value || "0", 10) || 0);
        try {
          await api(`/api/devices/${encodeURIComponent(dev.mac)}`, "PUT", {
            downloadLimitKBps: dl,
            uploadLimitKBps: ul,
          });
          showToast(`Saved limits for ${dev.ip}`);
        } catch (err) {
          showToast(err.message);
        }
      };

      applyBtn.addEventListener("click", applyLimits);
      [dlInput, ulInput].forEach((inp) => {
        inp.addEventListener("keydown", (e) => {
          if (e.key === "Enter") applyLimits();
        });
      });

      tr.querySelectorAll(".preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          if (btn.dataset.dl !== undefined) dlInput.value = btn.dataset.dl;
          if (btn.dataset.ul !== undefined) ulInput.value = btn.dataset.ul;
          applyLimits();
        });
      });

      blockBtn.addEventListener("click", async () => {
        const current = latestDevices.find((d) => d.mac === dev.mac);
        const nextBlocked = !(current && current.blocked);
        try {
          await api(`/api/devices/${encodeURIComponent(dev.mac)}`, "PUT", {
            blocked: nextBlocked,
          });
          showToast(nextBlocked ? `Blocked ${dev.ip}` : `Unblocked ${dev.ip}`);
        } catch (err) {
          showToast(err.message);
        }
      });
    }

    return tr;
  }

  function updateRow(tr, dev) {
    const nickInput = tr.querySelector('[data-role="nick"]');
    if (document.activeElement !== nickInput) {
      nickInput.value = dev.nickname || "";
    }

    const dtype = dev.deviceType || "Device";
    const icon = typeIcons[dtype] || "🔹";
    tr.querySelector('[data-role="model"]').textContent = dev.model || dev.vendor || "Unknown Device";

    const sub = [dev.vendor, dev.hostname].filter(Boolean).join(" • ");
    tr.querySelector('[data-role="vendorHost"]').textContent = sub || "LAN Device";

    const badges = tr.querySelector('[data-role="badges"]');
    const badgeHTML = [`<span class="badge badge-type">${icon} ${dtype}</span>`];
    if (dev.isGateway) badgeHTML.push(`<span class="badge badge-info">Gateway</span>`);
    if (dev.isHost) badgeHTML.push(`<span class="badge badge-ok">This PC</span>`);
    if (dev.blocked) badgeHTML.push(`<span class="badge badge-danger">Blocked</span>`);
    else if (dev.downloadLimitKBps > 0 || dev.uploadLimitKBps > 0) {
      badgeHTML.push(`<span class="badge badge-warn">Limited</span>`);
    }
    badges.innerHTML = badgeHTML.join("");

    tr.querySelector('[data-role="ip"]').textContent = dev.ip;
    tr.querySelector('[data-role="mac"]').textContent = dev.mac;
    tr.querySelector('[data-role="dlLive"]').textContent = formatRate(dev.downloadBps);
    tr.querySelector('[data-role="ulLive"]').textContent = formatRate(dev.uploadBps);
    tr.querySelector('[data-role="dlBar"]').style.width = `${meterPct(dev.downloadBps)}%`;
    tr.querySelector('[data-role="ulBar"]').style.width = `${meterPct(dev.uploadBps)}%`;
    tr.querySelector('[data-role="dlTotal"]').textContent = `Total: ${formatBytes(dev.totalDownBytes)}`;
    tr.querySelector('[data-role="ulTotal"]').textContent = `Total: ${formatBytes(dev.totalUpBytes)}`;

    const dlInput = tr.querySelector('[data-role="dlLimit"]');
    if (dlInput && document.activeElement !== dlInput) {
      dlInput.value = dev.downloadLimitKBps > 0 ? String(dev.downloadLimitKBps) : "";
    }
    const ulInput = tr.querySelector('[data-role="ulLimit"]');
    if (ulInput && document.activeElement !== ulInput) {
      ulInput.value = dev.uploadLimitKBps > 0 ? String(dev.uploadLimitKBps) : "";
    }

    const blockBtn = tr.querySelector('[data-action="block"]');
    if (blockBtn) {
      blockBtn.textContent = dev.blocked ? "Unblock" : "Block";
      blockBtn.className = dev.blocked ? "btn btn-sm btn-success" : "btn btn-sm btn-danger";
    }
  }

  function renderDevices(devices) {
    latestDevices = devices || [];
    els.kpiDevices.textContent = String(latestDevices.length);

    let totalDown = 0;
    let totalUp = 0;
    for (const d of latestDevices) {
      if (d.isGateway) continue;
      totalDown += d.downloadBps || 0;
      totalUp += d.uploadBps || 0;
    }
    els.kpiDown.textContent = formatRate(totalDown);
    els.kpiUp.textContent = formatRate(totalUp);

    if (latestDevices.length === 0) {
      rowMap.clear();
      els.devicesBody.innerHTML = `<tr><td colspan="7" class="empty-cell">No devices discovered yet. Click "Scan Network".</td></tr>`;
      return;
    }

    const activeMacs = new Set(latestDevices.map((d) => d.mac));
    for (const [mac, tr] of rowMap.entries()) {
      if (!activeMacs.has(mac)) {
        tr.remove();
        rowMap.delete(mac);
      }
    }

    if (rowMap.size === 0) {
      els.devicesBody.innerHTML = "";
    }

    latestDevices.forEach((dev, idx) => {
      let tr = rowMap.get(dev.mac);
      if (!tr) {
        tr = buildRow(dev);
        rowMap.set(dev.mac, tr);
      }
      updateRow(tr, dev);

      const currentChild = els.devicesBody.children[idx];
      if (currentChild !== tr) {
        els.devicesBody.insertBefore(tr, currentChild || null);
      }
    });
  }

  const createProfile = async () => {
    const name = els.newProfileInput.value.trim();
    if (!name) return;
    try {
      await api("/api/profiles", "POST", { name, activate: true });
      els.newProfileInput.value = "";
      showToast(`Created & activated profile "${name}"`);
    } catch (err) {
      showToast(err.message);
    }
  };

  els.createProfileBtn.addEventListener("click", createProfile);
  els.newProfileInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") createProfile();
  });

  els.deleteProfileBtn.addEventListener("click", async () => {
    if (!latestStatus || !latestStatus.activeProfile) return;
    const name = latestStatus.activeProfile;
    try {
      await api(`/api/profiles/${encodeURIComponent(name)}`, "DELETE");
      showToast(`Deleted profile "${name}"`);
    } catch (err) {
      showToast(err.message);
    }
  });

  els.autoStartBtn.addEventListener("click", async () => {
    const next = !(latestStatus && latestStatus.autoStart);
    try {
      await api("/api/autostart", "POST", { enabled: next });
      showToast(next ? "Start with Windows enabled (starts in Tray)" : "Start with Windows disabled");
    } catch (err) {
      showToast(err.message);
    }
  });

  els.monitorBtn.addEventListener("click", async () => {
    const next = !(latestStatus && latestStatus.monitoringAll);
    try {
      await api("/api/monitor", "POST", { enabled: next });
      showToast(next ? "Monitoring live usage for all LAN devices" : "Monitor All disabled (ARP restored)");
    } catch (err) {
      showToast(err.message);
    }
  });

  els.scanBtn.addEventListener("click", async () => {
    try {
      await api("/api/scan", "POST");
      showToast("Scanning subnet + mDNS/UPnP/NetBIOS...");
    } catch (err) {
      showToast(err.message);
    }
  });

  els.restoreAllBtn.addEventListener("click", async () => {
    try {
      await api("/api/restore-all", "POST");
      showToast("Paused limits and restored ARP (saved profiles kept)");
    } catch (err) {
      showToast(err.message);
    }
  });

  function connectSSE() {
    const ev = new EventSource("/api/events");
    ev.onmessage = (msg) => {
      try {
        const data = JSON.parse(msg.data);
        renderStatus(data.status);
        renderDevices(data.devices);
        els.statusHint.textContent = `Connected • Updated ${new Date().toLocaleTimeString()}`;
      } catch (_) {}
    };
    ev.onerror = () => {
      els.statusHint.textContent = "Reconnecting...";
    };
  }

  connectSSE();
})();
