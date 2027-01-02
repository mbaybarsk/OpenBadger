(function () {
  "use strict";

  // 1. Theme & Sidebar Dock persistence
  var root = document.documentElement;
  var savedTheme = localStorage.getItem("openbadger-theme");
  if (savedTheme === "dark" || (!savedTheme && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches)) {
    root.setAttribute("data-theme", "dark");
  }
  if (localStorage.getItem("openbadger-sidebar") === "collapsed") {
    root.setAttribute("data-sidebar", "collapsed");
  }

  function updateThemeButton() {
    var btn = document.getElementById("theme-toggle-btn");
    if (!btn) return;
    var isDark = root.getAttribute("data-theme") === "dark";
    var label = btn.querySelector("span");
    if (label) label.textContent = isDark ? "Light" : "Dark";
  }

  function updateSidebarDockButton() {
    var dockBtn = document.getElementById("sidebar-dock-btn");
    if (!dockBtn) return;
    var collapsed = root.getAttribute("data-sidebar") === "collapsed";
    dockBtn.title = collapsed ? "Expand sidebar" : "Collapse sidebar";
  }

  document.addEventListener("DOMContentLoaded", function () {
    updateThemeButton();
    updateSidebarDockButton();

    var dockBtn = document.getElementById("sidebar-dock-btn");
    if (dockBtn) {
      dockBtn.addEventListener("click", function () {
        var nextCollapsed = root.getAttribute("data-sidebar") !== "collapsed";
        if (nextCollapsed) {
          root.setAttribute("data-sidebar", "collapsed");
          localStorage.setItem("openbadger-sidebar", "collapsed");
        } else {
          root.removeAttribute("data-sidebar");
          localStorage.removeItem("openbadger-sidebar");
        }
        updateSidebarDockButton();
      });
    }

    var themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        localStorage.setItem("openbadger-theme", next);
        updateThemeButton();
      });
    }

    // 2. Mobile sidebar toggle
    var sidebar = document.getElementById("app-sidebar");
    var backdrop = document.getElementById("sidebar-backdrop");
    var menuBtn = document.getElementById("mobile-menu-btn");
    function closeSidebar() {
      if (sidebar) sidebar.classList.remove("open");
      if (backdrop) backdrop.classList.remove("open");
    }
    if (menuBtn && sidebar && backdrop) {
      menuBtn.addEventListener("click", function () {
        sidebar.classList.toggle("open");
        backdrop.classList.toggle("open");
      });
      backdrop.addEventListener("click", closeSidebar);
    }

    // 3. Subnet chip one-click fill
    document.querySelectorAll("[data-fill-cidr]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        var cidr = chip.getAttribute("data-fill-cidr");
        var targetSelector = chip.getAttribute("data-target-input") || "#discover-cidr";
        var input = document.querySelector(targetSelector);
        if (input) {
          input.value = cidr;
          input.focus();
          showToast("Selected target " + cidr);
        }
      });
    });

    // 4. Discovery protocol dynamic credential fields
    document.querySelectorAll("[data-protocol-select]").forEach(function (select) {
      function syncProtocolFields() {
        var form = select.closest("form");
        if (!form) return;
        var proto = select.value;
        var credWrap = form.querySelector("[data-credential-wrap]");
        var snmpQuickWrap = form.querySelector("[data-snmp-quick-wrap]");
        var credSelect = form.querySelector("[data-credential-select]");

        var noSingleCred = proto === "icmp" || proto === "arp" || proto === "fingerprint" || proto === "auto";
        if (credWrap) {
          credWrap.classList.toggle("hidden", noSingleCred);
        }
        if (snmpQuickWrap) {
          snmpQuickWrap.classList.toggle("hidden", proto !== "snmp" && proto !== "auto");
        }
        form.querySelectorAll("[data-winrm-options]").forEach(function (el) {
          el.classList.toggle("hidden", proto !== "winrm");
        });
        form.querySelectorAll("[data-ad-options]").forEach(function (el) {
          el.classList.toggle("hidden", proto !== "ad");
        });
        var targetInput = form.querySelector("input[name='cidr']");
        if (targetInput) {
          var targetLabel = targetInput.id ? form.querySelector("label[for='" + targetInput.id + "']") : null;
          if (!targetInput.hasAttribute("data-orig-placeholder")) {
            targetInput.setAttribute("data-orig-placeholder", targetInput.getAttribute("placeholder") || "");
          }
          if (targetLabel && !targetLabel.hasAttribute("data-orig-label")) {
            targetLabel.setAttribute("data-orig-label", targetLabel.textContent || "");
          }
          if (proto === "ad") {
            targetInput.setAttribute("placeholder", "e.g. dc01.corp.local, 10.0.0.10, or leave blank for AD credential default DC");
            targetInput.removeAttribute("required");
            if (targetLabel) targetLabel.textContent = "Domain Controller (Hostname / IP, optional if set on credential)";
          } else {
            targetInput.setAttribute("placeholder", targetInput.getAttribute("data-orig-placeholder") || "");
            targetInput.setAttribute("required", "required");
            if (targetLabel) targetLabel.textContent = targetLabel.getAttribute("data-orig-label") || "";
          }
        }
        if (credSelect) {
          Array.from(credSelect.options).forEach(function (opt) {
            var optProto = opt.getAttribute("data-proto");
            if (!optProto) {
              opt.hidden = false;
              return;
            }
            var isWinShared = (proto === "smb" || proto === "winrm") && (optProto === "smb" || optProto === "winrm");
            var isADShared = proto === "ad" && (optProto === "ad" || optProto === "smb" || optProto === "winrm");
            var matches = optProto === proto || isWinShared || isADShared;
            opt.hidden = !matches;
            if (!matches && opt.selected) {
              credSelect.value = "";
            }
          });
        }
      }
      select.addEventListener("change", syncProtocolFields);
      syncProtocolFields();
    });

    // 5. Saved target dropdown fills target input in discovery form
    document.querySelectorAll("[data-saved-range-select]").forEach(function (select) {
      select.addEventListener("change", function () {
        var opt = select.options[select.selectedIndex];
        if (!opt || !opt.value) return;
        var form = select.closest("form");
        if (!form) return;
        var cidrInput = form.querySelector("input[name='cidr']");
        var exclInput = form.querySelector("input[name='exclusions']");
        if (cidrInput && opt.getAttribute("data-cidr")) {
          cidrInput.value = opt.getAttribute("data-cidr");
        }
        if (exclInput && opt.getAttribute("data-exclusions") !== null) {
          exclInput.value = opt.getAttribute("data-exclusions");
        }
      });
    });

    // 6. Schedule frequency preset selector
    var presetSelect = document.getElementById("schedule-preset");
    var cronInput = document.getElementById("schedule-cron");
    if (presetSelect && cronInput) {
      presetSelect.addEventListener("change", function () {
        if (presetSelect.value && presetSelect.value !== "custom") {
          cronInput.value = presetSelect.value;
        }
      });
    }

    // 7. Schedule target range / scan profile "new vs existing" toggles
    var schedRangeSelect = document.getElementById("sched-target-range");
    var schedNewRangeWrap = document.getElementById("sched-new-range-wrap");
    if (schedRangeSelect && schedNewRangeWrap) {
      function syncSchedRange() {
        schedNewRangeWrap.classList.toggle("hidden", schedRangeSelect.value !== "__new__");
      }
      schedRangeSelect.addEventListener("change", syncSchedRange);
      syncSchedRange();
    }

    var schedProfileSelect = document.getElementById("sched-scan-profile");
    var schedNewProfileWrap = document.getElementById("sched-new-profile-wrap");
    if (schedProfileSelect && schedNewProfileWrap) {
      function syncSchedProfile() {
        schedNewProfileWrap.classList.toggle("hidden", schedProfileSelect.value !== "__new__");
      }
      schedProfileSelect.addEventListener("change", syncSchedProfile);
      syncSchedProfile();
    }

    // 8. Credential form protocol switcher (Settings page)
    var credProtoSelect = document.getElementById("cred-protocol-select");
    if (credProtoSelect) {
      function syncCredForm() {
        var proto = credProtoSelect.value;
        document.querySelectorAll("[data-cred-section]").forEach(function (el) {
          el.classList.toggle("hidden", el.getAttribute("data-cred-section") !== proto);
        });
      }
      credProtoSelect.addEventListener("change", syncCredForm);
      syncCredForm();
    }

    var snmpVerSelect = document.getElementById("snmp-version-select");
    if (snmpVerSelect) {
      function syncSnmpVer() {
        var v = snmpVerSelect.value;
        document.querySelectorAll("[data-snmp-ver]").forEach(function (el) {
          el.classList.toggle("hidden", el.getAttribute("data-snmp-ver") !== v);
        });
      }
      snmpVerSelect.addEventListener("change", syncSnmpVer);
      syncSnmpVer();
    }

    // 9. Settings Tabs (with ?tab= query param support)
    function activateSettingsTab(tabId) {
      var targetBtn = document.querySelector('[data-tab-btn="' + tabId + '"]');
      if (!targetBtn) return false;
      document.querySelectorAll("[data-tab-btn]").forEach(function (b) {
        b.classList.toggle("active", b === targetBtn);
      });
      document.querySelectorAll("[data-tab-panel]").forEach(function (p) {
        p.classList.toggle("active", p.getAttribute("data-tab-panel") === tabId);
      });
      if (window.location.pathname === "/settings") {
        document.querySelectorAll("[data-nav-settings-tab]").forEach(function (link) {
          var key = link.getAttribute("data-nav-settings-tab");
          var isMatch = key === tabId || (key === "all" && tabId !== "subnets" && tabId !== "credentials" && tabId !== "notifications" && tabId !== "auth" && tabId !== "security");
          link.classList.toggle("active", isMatch);
        });
      }
      return true;
    }

    document.querySelectorAll("[data-tab-btn]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var tabId = btn.getAttribute("data-tab-btn");
        activateSettingsTab(tabId);
      });
    });

    if (window.location.pathname === "/settings") {
      var requestedTab = new URLSearchParams(window.location.search).get("tab");
      if (requestedTab) {
        activateSettingsTab(requestedTab);
      }
    }

    // 10. Asset instant search, governance filters & bulk selection
    var assetSearch = document.getElementById("asset-search");
    var assetSiteFilter = document.getElementById("asset-site-filter");
    var assetLifecycleFilter = document.getElementById("asset-lifecycle-filter");
    var assetFormFactorFilter = document.getElementById("asset-form-factor-filter");
    var assetTagFilter = document.getElementById("asset-tag-filter");
    var assetStatusPills = document.querySelectorAll("[data-asset-status-filter]");
    var assetTable = document.getElementById("assets-table");
    var currentAssetStatus = "all";

    function filterAssets() {
      if (!assetTable) return;
      var q = assetSearch ? assetSearch.value.trim().toLowerCase() : "";
      var site = assetSiteFilter ? assetSiteFilter.value : "";
      var lifecycle = assetLifecycleFilter ? assetLifecycleFilter.value : "";
      var formFactor = assetFormFactorFilter ? assetFormFactorFilter.value : "";
      var tag = assetTagFilter ? assetTagFilter.value.trim().toLowerCase() : "";
      var rows = assetTable.querySelectorAll("tbody tr[data-asset-row]");
      var visible = 0;

      rows.forEach(function (row) {
        var haystack = (row.getAttribute("data-search") || "").toLowerCase();
        var rowSite = row.getAttribute("data-site") || "";
        var rowStatus = row.getAttribute("data-status") || "";
        var rowLifecycle = row.getAttribute("data-lifecycle") || "";
        var rowFormFactor = row.getAttribute("data-form-factor") || "";
        var rowVirtual = row.getAttribute("data-virtual") === "true";
        var rowTags = (row.getAttribute("data-tags") || "").split(",").filter(Boolean);

        var matchQuery = !q || haystack.indexOf(q) !== -1;
        var matchSite = !site || rowSite === site;
        var matchStatus = currentAssetStatus === "all" || rowStatus === currentAssetStatus;
        var matchLifecycle = !lifecycle || rowLifecycle === lifecycle;
        var matchFormFactor = !formFactor ||
          (formFactor === "virtual" && rowVirtual) ||
          (formFactor === "physical" && !rowVirtual) ||
          rowFormFactor === formFactor;
        var matchTag = !tag || rowTags.indexOf(tag) !== -1;

        var show = matchQuery && matchSite && matchStatus && matchLifecycle && matchFormFactor && matchTag;
        row.classList.toggle("hidden", !show);
        if (show) visible++;
      });

      var countEl = document.getElementById("asset-visible-count");
      if (countEl) {
        countEl.textContent = visible + " shown";
      }

      var noMatchRow = document.getElementById("asset-no-match-row");
      if (noMatchRow) {
        noMatchRow.classList.toggle("hidden", visible > 0 || rows.length === 0);
      }
    }

    if (assetSearch) assetSearch.addEventListener("input", filterAssets);
    if (assetSiteFilter) assetSiteFilter.addEventListener("change", filterAssets);
    if (assetLifecycleFilter) assetLifecycleFilter.addEventListener("change", filterAssets);
    if (assetFormFactorFilter) assetFormFactorFilter.addEventListener("change", filterAssets);
    if (assetTagFilter) assetTagFilter.addEventListener("change", filterAssets);
    assetStatusPills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        currentAssetStatus = pill.getAttribute("data-asset-status-filter");
        assetStatusPills.forEach(function (p) { p.classList.toggle("active", p === pill); });
        filterAssets();
      });
    });

    // Bulk asset selection bar
    var selectAllAssets = document.getElementById("select-all-assets");
    var bulkBar = document.getElementById("bulk-action-bar");
    var bulkCountEl = document.getElementById("bulk-selected-count");
    var bulkMergeBtn = document.getElementById("bulk-merge-btn");
    function syncBulkBar() {
      if (!assetTable || !bulkBar) return;
      var checked = assetTable.querySelectorAll(".asset-select-cb:checked");
      var n = checked.length;
      bulkBar.classList.toggle("hidden", n === 0);
      if (bulkCountEl) bulkCountEl.textContent = n + " selected";
      if (bulkMergeBtn) bulkMergeBtn.classList.toggle("hidden", n !== 2);
    }
    if (assetTable) {
      assetTable.querySelectorAll(".asset-select-cb").forEach(function (cb) {
        cb.addEventListener("change", syncBulkBar);
      });
    }
    if (selectAllAssets && assetTable) {
      selectAllAssets.addEventListener("change", function () {
        var rows = assetTable.querySelectorAll("tbody tr[data-asset-row]:not(.hidden)");
        rows.forEach(function (row) {
          var cb = row.querySelector(".asset-select-cb");
          if (cb) cb.checked = selectAllAssets.checked;
        });
        syncBulkBar();
      });
    }

    // Interactive Tag Mechanism (Inline +Tag popover on /assets & live chip editor on /assets/{id})
    function tagPillColorClass(tag) {
      var l = (tag || "").toLowerCase();
      if (l === "critical") return " tag-pill-critical";
      if (l === "high") return " tag-pill-high";
      return "";
    }

    function sendTagUpdate(assetId, tag, mode) {
      var body = new URLSearchParams();
      body.append("asset_id", assetId);
      body.append("tag", tag);
      body.append("mode", mode || "toggle");
      return fetch("/assets/tags", {
        method: "POST",
        headers: {
          "X-Requested-With": "fetch",
          "Accept": "application/json",
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: body.toString()
      }).then(function (resp) {
        return resp.json().then(function (data) {
          if (!resp.ok) throw new Error((data && data.error) || "Failed to update tag");
          return data;
        });
      });
    }

    var presetTagSet = { critical: true, high: true, prod: true, pci: true, dmz: true, infra: true };

    function deleteTagGlobally(tag) {
      var body = new URLSearchParams();
      body.append("tag", tag);
      return fetch("/assets/tags/delete", {
        method: "POST",
        headers: {
          "X-Requested-With": "fetch",
          "Accept": "application/json",
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: body.toString()
      }).then(function (resp) {
        return resp.json().then(function (data) {
          if (!resp.ok) throw new Error((data && data.error) || "Failed to delete tag");
          return data;
        });
      });
    }

    // A. Inline +Tag Popover on Asset Inventory table
    var tagPopover = document.getElementById("tag-popover");
    var tagPopoverInput = document.getElementById("tag-popover-input");
    var tagPopoverList = document.getElementById("tag-popover-list");
    var tagPopoverCreate = document.getElementById("tag-popover-create");
    var activePopoverAssetId = null;
    var knownTags = [];

    if (tagPopover) {
      knownTags = (tagPopover.getAttribute("data-all-tags") || "")
        .split(",")
        .map(function (t) { return t.trim(); })
        .filter(Boolean);

      function addKnownTag(tag) {
        var lower = tag.toLowerCase();
        if (!knownTags.some(function (t) { return t.toLowerCase() === lower; })) {
          knownTags.push(tag);
          if (assetTagFilter) {
            var opt = document.createElement("option");
            opt.value = lower;
            opt.textContent = tag;
            assetTagFilter.appendChild(opt);
          }
          var dl = document.getElementById("all-tags-datalist");
          if (dl) {
            var dopt = document.createElement("option");
            dopt.value = tag;
            dl.appendChild(dopt);
          }
        }
      }

      function getRowTags(assetId) {
        var container = document.querySelector('[data-asset-tags="' + assetId + '"]');
        if (!container) return [];
        var row = container.closest("tr[data-asset-row]");
        if (!row) return [];
        return (row.getAttribute("data-tags") || "").split(",").filter(Boolean);
      }

      function renderRowTags(assetId, tags) {
        var container = document.querySelector('[data-asset-tags="' + assetId + '"]');
        if (!container) return;
        var row = container.closest("tr[data-asset-row]");
        if (row) {
          row.setAttribute("data-tags", tags.map(function (t) { return t.toLowerCase(); }).join(","));
        }
        container.innerHTML = "";
        tags.forEach(function (t) {
          addKnownTag(t);
          var span = document.createElement("span");
          span.className = "tag-pill" + tagPillColorClass(t);
          span.textContent = t;
          var rm = document.createElement("button");
          rm.type = "button";
          rm.className = "tag-remove-btn";
          rm.setAttribute("data-remove-tag", t);
          rm.setAttribute("data-asset-id", assetId);
          rm.title = "Remove " + t;
          rm.setAttribute("aria-label", "Remove " + t);
          rm.innerHTML = "&times;";
          span.appendChild(rm);
          container.appendChild(span);
        });
        var addBtn = document.createElement("button");
        addBtn.type = "button";
        addBtn.className = "tag-add-btn";
        addBtn.setAttribute("data-open-tag-popover", assetId);
        addBtn.title = "Add or toggle tags";
        addBtn.textContent = "+ Tag";
        container.appendChild(addBtn);
      }

      function renderPopoverItems() {
        if (!activePopoverAssetId) return;
        var q = (tagPopoverInput.value || "").trim();
        var qLower = q.toLowerCase();
        var currentLower = getRowTags(activePopoverAssetId);

        tagPopoverList.innerHTML = "";
        var exactMatch = false;
        knownTags.forEach(function (t) {
          var tLower = t.toLowerCase();
          if (tLower === qLower) exactMatch = true;
          if (qLower && tLower.indexOf(qLower) === -1) return;

          var isChecked = currentLower.indexOf(tLower) !== -1;
          var rowWrap = document.createElement("div");
          rowWrap.className = "tag-popover-row" + (isChecked ? " active" : "");

          var item = document.createElement("button");
          item.type = "button";
          item.className = "tag-popover-item";
          item.innerHTML =
            '<span class="tag-popover-check">' + (isChecked ? "&#10003;" : "") + '</span>' +
            '<span class="tag-pill' + tagPillColorClass(t) + '">' + t.replace(/</g, "&lt;") + '</span>';
          item.addEventListener("click", function () {
            applyPopoverTag(t, "toggle");
          });
          rowWrap.appendChild(item);

          if (!presetTagSet[tLower]) {
            var delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "tag-popover-del";
            delBtn.title = 'Delete "' + t + '" from all assets';
            delBtn.setAttribute("aria-label", 'Delete tag ' + t);
            delBtn.innerHTML = "&times;";
            delBtn.addEventListener("click", function (ev) {
              ev.stopPropagation();
              if (!window.confirm('Delete tag "' + t + '" from all assets?')) return;
              deleteTagGlobally(t)
                .then(function (res) {
                  knownTags = knownTags.filter(function (k) { return k.toLowerCase() !== tLower; });
                  // Remove from filter dropdown & datalist
                  if (assetTagFilter) {
                    Array.from(assetTagFilter.options).forEach(function (opt) {
                      if (opt.value.toLowerCase() === tLower) opt.remove();
                    });
                    if (assetTagFilter.value.toLowerCase() === tLower) assetTagFilter.value = "";
                  }
                  var dl = document.getElementById("all-tags-datalist");
                  if (dl) {
                    Array.from(dl.options).forEach(function (opt) {
                      if (opt.value.toLowerCase() === tLower) opt.remove();
                    });
                  }
                  // Remove from every visible row in DOM
                  document.querySelectorAll("[data-asset-tags]").forEach(function (container) {
                    var aid = container.getAttribute("data-asset-tags");
                    var existing = getRowTags(aid).filter(function (x) { return x !== tLower; });
                    var pills = Array.from(container.querySelectorAll(".tag-pill"))
                      .map(function (el) { return el.firstChild ? el.firstChild.textContent.trim() : ""; })
                      .filter(function (x) { return x && x.toLowerCase() !== tLower; });
                    if (existing.length !== pills.length || container.querySelector('[data-remove-tag]')) {
                      renderRowTags(aid, pills);
                    }
                  });
                  renderPopoverItems();
                  filterAssets();
                  showToast((res && res.message) || ('Deleted tag "' + t + '".'));
                })
                .catch(function (err) {
                  showToast(err.message || "Could not delete tag");
                });
            });
            rowWrap.appendChild(delBtn);
          }

          tagPopoverList.appendChild(rowWrap);
        });

        if (q && !exactMatch) {
          tagPopoverCreate.classList.remove("hidden");
          tagPopoverCreate.textContent = '+ Create & assign "' + q + '"';
        } else {
          tagPopoverCreate.classList.add("hidden");
        }
      }

      function applyPopoverTag(tag, mode) {
        if (!activePopoverAssetId || !tag) return;
        var assetId = activePopoverAssetId;
        sendTagUpdate(assetId, tag, mode)
          .then(function (data) {
            renderRowTags(assetId, data.tags || []);
            if (mode === "add") {
              tagPopoverInput.value = "";
            }
            renderPopoverItems();
            showToast('Updated tag "' + tag + '".');
          })
          .catch(function (err) {
            showToast(err.message || "Could not update tag");
          });
      }

      function closeTagPopover() {
        tagPopover.classList.add("hidden");
        activePopoverAssetId = null;
      }

      function openTagPopover(triggerBtn, assetId) {
        activePopoverAssetId = assetId;
        tagPopoverInput.value = "";
        tagPopover.classList.remove("hidden");
        renderPopoverItems();

        var rect = triggerBtn.getBoundingClientRect();
        var top = rect.bottom + window.scrollY + 4;
        var left = Math.min(rect.left + window.scrollX, window.innerWidth - 250);
        tagPopover.style.top = top + "px";
        tagPopover.style.left = Math.max(8, left) + "px";
        tagPopoverInput.focus();
      }

      tagPopoverInput.addEventListener("input", renderPopoverItems);
      tagPopoverInput.addEventListener("keydown", function (e) {
        if (e.key === "Escape") {
          closeTagPopover();
        } else if (e.key === "Enter") {
          e.preventDefault();
          var val = tagPopoverInput.value.trim();
          if (val) applyPopoverTag(val, "add");
        }
      });
      tagPopoverCreate.addEventListener("click", function () {
        var val = tagPopoverInput.value.trim();
        if (val) applyPopoverTag(val, "add");
      });

      document.addEventListener("click", function (e) {
        var openBtn = e.target.closest("[data-open-tag-popover]");
        if (openBtn) {
          e.preventDefault();
          e.stopPropagation();
          var aid = openBtn.getAttribute("data-open-tag-popover");
          if (activePopoverAssetId === aid && !tagPopover.classList.contains("hidden")) {
            closeTagPopover();
          } else {
            openTagPopover(openBtn, aid);
          }
          return;
        }

        var rmBtn = e.target.closest("[data-remove-tag]");
        if (rmBtn) {
          e.preventDefault();
          e.stopPropagation();
          var rAid = rmBtn.getAttribute("data-asset-id");
          var rTag = rmBtn.getAttribute("data-remove-tag");
          sendTagUpdate(rAid, rTag, "remove")
            .then(function (data) {
              renderRowTags(rAid, data.tags || []);
              if (activePopoverAssetId === rAid) renderPopoverItems();
              showToast('Removed tag "' + rTag + '".');
            })
            .catch(function (err) {
              showToast(err.message || "Could not remove tag");
            });
          return;
        }

        if (!tagPopover.classList.contains("hidden") && !tagPopover.contains(e.target)) {
          closeTagPopover();
        }
      });
    }

    // B. Live Interactive Tag Chip Editor on Asset Detail page
    var detailTagEditor = document.getElementById("detail-tag-editor");
    if (detailTagEditor) {
      var detailAssetId = detailTagEditor.getAttribute("data-asset-id");
      var detailActiveTags = document.getElementById("detail-active-tags");
      var detailTagInput = document.getElementById("detail-tag-input");
      var detailTagAddBtn = document.getElementById("detail-tag-add-btn");
      var metaTagsHidden = document.getElementById("meta-tags");

      function renderDetailTags(tags) {
        if (metaTagsHidden) metaTagsHidden.value = tags.join(", ");
        var lowerSet = tags.map(function (t) { return t.toLowerCase(); });

        if (detailActiveTags) {
          detailActiveTags.innerHTML = "";
          tags.forEach(function (t) {
            var span = document.createElement("span");
            span.className = "tag-pill" + tagPillColorClass(t);
            span.textContent = t;
            var rm = document.createElement("button");
            rm.type = "button";
            rm.className = "tag-remove-btn";
            rm.setAttribute("data-detail-remove-tag", t);
            rm.title = "Remove " + t;
            rm.setAttribute("aria-label", "Remove " + t);
            rm.innerHTML = "&times;";
            span.appendChild(rm);
            detailActiveTags.appendChild(span);
          });
        }

        document.querySelectorAll("[data-detail-toggle-tag]").forEach(function (chip) {
          var ct = (chip.getAttribute("data-detail-toggle-tag") || "").toLowerCase();
          chip.classList.toggle("active", lowerSet.indexOf(ct) !== -1);
        });
      }

      function applyDetailTag(tag, mode) {
        tag = (tag || "").trim();
        if (!tag || !detailAssetId) return;
        sendTagUpdate(detailAssetId, tag, mode)
          .then(function (data) {
            renderDetailTags(data.tags || []);
            if (mode === "add" && detailTagInput) detailTagInput.value = "";
            showToast(mode === "remove" ? 'Removed tag "' + tag + '".' : 'Saved tag "' + tag + '".');
          })
          .catch(function (err) {
            showToast(err.message || "Could not update tag");
          });
      }

      if (detailTagInput) {
        detailTagInput.addEventListener("keydown", function (e) {
          if (e.key === "Enter" || e.key === ",") {
            e.preventDefault();
            var val = detailTagInput.value.replace(/,/g, "").trim();
            if (val) applyDetailTag(val, "add");
          }
        });
      }
      if (detailTagAddBtn) {
        detailTagAddBtn.addEventListener("click", function () {
          var val = detailTagInput ? detailTagInput.value.trim() : "";
          if (val) applyDetailTag(val, "add");
        });
      }
      detailTagEditor.addEventListener("click", function (e) {
        var rm = e.target.closest("[data-detail-remove-tag]");
        if (rm) {
          applyDetailTag(rm.getAttribute("data-detail-remove-tag"), "remove");
        }
      });
      document.querySelectorAll("[data-detail-toggle-tag]").forEach(function (chip) {
        chip.addEventListener("click", function () {
          applyDetailTag(chip.getAttribute("data-detail-toggle-tag"), "toggle");
        });
      });
    }

    // Notification channel type switcher (Settings page)
    var notifTypeSelect = document.getElementById("notif-type-select");
    if (notifTypeSelect) {
      function syncNotifForm() {
        var isEmail = notifTypeSelect.value === "email";
        document.querySelectorAll('[data-notif-section="webhook"]').forEach(function (el) {
          el.classList.toggle("hidden", isEmail);
        });
        document.querySelectorAll('[data-notif-section="email"]').forEach(function (el) {
          el.classList.toggle("hidden", !isEmail);
        });
      }
      notifTypeSelect.addEventListener("change", syncNotifForm);
      syncNotifForm();
    }

    // In-place async row actions (Reports Approve / Archive without scroll jump)
    document.querySelectorAll("form[data-async-row-action]").forEach(function (form) {
      form.addEventListener("submit", function (e) {
        e.preventDefault();
        var confirmMsg = form.getAttribute("data-confirm");
        if (confirmMsg && !window.confirm(confirmMsg)) return;

        var btn = form.querySelector("button[type='submit']");
        var origText = btn ? btn.textContent : "";
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Saving...";
        }

        var targetUrl = form.getAttribute("action") || "/assets/bulk";
        var body = new URLSearchParams(new FormData(form));
        fetch(targetUrl, {
          method: "POST",
          headers: {
            "X-Requested-With": "fetch",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: body.toString()
        })
          .then(function (resp) {
            return resp.text().then(function (text) {
              var data = null;
              try { data = text ? JSON.parse(text) : null; } catch (_) {}
              return { ok: resp.ok, status: resp.status, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok) {
              throw new Error((res.data && res.data.error) || "Action failed");
            }
            var row = form.closest("tr");
            var countSel = form.getAttribute("data-count-target");
            if (countSel) {
              var countEl = document.querySelector(countSel);
              if (countEl) {
                var next = Math.max(0, (parseInt(countEl.textContent, 10) || 1) - 1);
                countEl.textContent = String(next);
              }
            }
            if (row) {
              row.style.transition = "opacity 0.18s ease";
              row.style.opacity = "0";
              setTimeout(function () {
                var tbody = row.parentElement;
                row.remove();
                if (tbody && tbody.querySelectorAll("tr").length === 0) {
                  var tr = document.createElement("tr");
                  tr.innerHTML = '<td colspan="6"><div class="empty-state" style="padding:1.25rem;">All items in this list have been handled.</div></td>';
                  tbody.appendChild(tr);
                }
              }, 180);
            }
            showToast((res.data && res.data.message) || "Updated.");
          })
          .catch(function (err) {
            if (btn) {
              btn.disabled = false;
              btn.textContent = origText;
            }
            showToast(err.message || "Request failed");
          });
      });
    });

    // In-place quick Approve button on Asset Inventory rows (no reload / no scroll jump)
    document.querySelectorAll("[data-async-approve-asset]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var assetId = btn.getAttribute("data-async-approve-asset");
        if (!assetId) return;
        btn.disabled = true;
        btn.textContent = "Approving...";

        var body = new URLSearchParams();
        body.append("asset_ids", assetId);
        body.append("action", "approve");

        fetch("/assets/bulk", {
          method: "POST",
          headers: {
            "X-Requested-With": "fetch",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: body.toString()
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              return { ok: resp.ok, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok) {
              throw new Error((res.data && res.data.error) || "Approve failed");
            }
            var row = btn.closest("tr");
            if (row) {
              row.setAttribute("data-lifecycle", "authorized");
              var badge = row.querySelector("[data-lifecycle-badge]");
              if (badge) {
                badge.textContent = "Authorized";
                badge.className = "badge badge-success";
              }
            }
            btn.remove();
            filterAssets();
            showToast("Device approved (Authorized).");
          })
          .catch(function (err) {
            btn.disabled = false;
            btn.textContent = "Approve";
            showToast(err.message || "Approve failed");
          });
      });
    });

    // 11. Jobs status filter pills
    var jobStatusPills = document.querySelectorAll("[data-job-status-filter]");
    var jobsTable = document.getElementById("jobs-table");
    jobStatusPills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        var status = pill.getAttribute("data-job-status-filter");
        jobStatusPills.forEach(function (p) { p.classList.toggle("active", p === pill); });
        if (!jobsTable) return;
        jobsTable.querySelectorAll("tbody tr[data-job-status]").forEach(function (row) {
          var match = status === "all" || row.getAttribute("data-job-status") === status;
          row.classList.toggle("hidden", !match);
        });
      });
    });

    // 12. Copy to clipboard buttons
    document.querySelectorAll("[data-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var val = btn.getAttribute("data-copy");
        if (!val) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(val).then(function () {
            showToast("Copied " + val);
          });
        } else {
          showToast(val);
        }
      });
    });

    // 13. Password reveal toggle on login page
    document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var input = document.getElementById(btn.getAttribute("data-toggle-password"));
        if (!input) return;
        var isHidden = input.type === "password";
        input.type = isHidden ? "text" : "password";
        btn.textContent = isHidden ? "Hide" : "Show";
      });
    });

    // 14. Credential Test Connection (Settings page)
    var credTestForm = document.getElementById("cred-test-form");
    if (credTestForm) {
      credTestForm.addEventListener("submit", function (e) {
        e.preventDefault();
        var btn = document.getElementById("cred-test-btn");
        var resultEl = document.getElementById("cred-test-result");
        var credId = (document.getElementById("cred-test-select") || {}).value || "";
        var targetIp = ((document.getElementById("cred-test-ip") || {}).value || "").trim();
        var proto = (document.getElementById("cred-test-proto") || {}).value || "";
        if (!credId || !targetIp) return;

        if (btn) {
          btn.disabled = true;
          btn.textContent = "Testing...";
        }
        if (resultEl) {
          resultEl.classList.remove("hidden");
          resultEl.innerHTML = '<span class="badge badge-queued">Probing ' + targetIp.replace(/[<>&"]/g, "") + '...</span>';
        }

        fetch("/settings/credentials/test", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ credential_profile_id: credId, target_ip: targetIp, protocol: proto })
        })
          .then(function (res) { return res.json(); })
          .then(function (data) {
            if (!resultEl) return;
            resultEl.textContent = "";
            var badge = document.createElement("span");
            badge.className = data && data.ok ? "badge badge-success" : "badge badge-danger";
            badge.textContent = data && data.ok ? (data.summary || "Connection succeeded") : (data && data.error ? data.error : "Connection failed");
            resultEl.appendChild(badge);
          })
          .catch(function () {
            if (!resultEl) return;
            resultEl.textContent = "";
            var badge = document.createElement("span");
            badge.className = "badge badge-danger";
            badge.textContent = "Request failed while testing credential.";
            resultEl.appendChild(badge);
          })
          .finally(function () {
            if (btn) {
              btn.disabled = false;
              btn.textContent = "Test Connection";
            }
          });
      });
    }

    // 15. Clickable MAC address online vendor lookup
    document.querySelectorAll("[data-mac-lookup]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var mac = btn.getAttribute("data-mac-lookup");
        var assetId = btn.getAttribute("data-asset-id") || "";
        if (!mac || btn.disabled) return;

        var existing = btn.nextElementSibling;
        if (!existing || !existing.classList.contains("mac-lookup-result")) {
          existing = document.createElement("span");
          existing.className = "mac-lookup-result";
          btn.insertAdjacentElement("afterend", existing);
        }

        btn.disabled = true;
        existing.innerHTML = '<span class="badge badge-queued">Looking up...</span>';

        fetch("/api/v1/oui/lookup", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mac: mac, asset_id: assetId })
        })
          .then(function (res) { return res.json(); })
          .then(function (data) {
            existing.textContent = "";
            var badge = document.createElement("span");
            if (data && data.ok && data.vendor) {
              badge.className = "badge badge-success";
              badge.textContent = data.vendor + (data.provider ? " (" + data.provider + ")" : "");
              existing.appendChild(badge);
              showToast(mac + " → " + data.vendor + (data.saved ? " · Saved to asset" : ""));
            } else {
              badge.className = "badge badge-neutral";
              badge.textContent = (data && data.error) ? data.error : "Vendor not found";
              existing.appendChild(badge);
            }
          })
          .catch(function () {
            existing.textContent = "";
            var badge = document.createElement("span");
            badge.className = "badge badge-danger";
            badge.textContent = "Lookup failed";
            existing.appendChild(badge);
          })
          .finally(function () {
            btn.disabled = false;
          });
      });
    });

    // 16. Live polling when scans are running or queued
    var liveBanner = document.querySelector("[data-live-poll]");
    var initialActive = liveBanner ? parseInt(liveBanner.getAttribute("data-active-jobs") || "0", 10) : 0;
    if (liveBanner && initialActive > 0) {
      var pollTimer = setInterval(function () {
        fetch("/api/v1/ui/status", { credentials: "same-origin" })
          .then(function (res) { return res.ok ? res.json() : null; })
          .then(function (data) {
            if (!data) return;
            var badge = document.getElementById("nav-active-jobs");
            if (badge) {
              if (data.active_jobs > 0) {
                badge.textContent = data.active_jobs;
                badge.classList.remove("hidden");
              } else {
                badge.classList.add("hidden");
              }
            }
            if (data.active_jobs === 0) {
              clearInterval(pollTimer);
              window.location.reload();
            }
          })
          .catch(function () {});
      }, 3000);
    }

    // 17. Subnet IPAM Interactive Grid & Inspector
    var ipamGrid = document.getElementById("ipam-grid");
    if (ipamGrid) {
      var ipamSearch = document.getElementById("ipam-search");
      var ipamFilterBtns = document.querySelectorAll("[data-ipam-filter]");
      var activeIPAMFilter = "all";

      function applyIPAMFilters() {
        var q = ipamSearch ? ipamSearch.value.trim().toLowerCase() : "";
        ipamGrid.querySelectorAll(".ipam-cell").forEach(function (cell) {
          var status = cell.getAttribute("data-status") || "";
          var hay = cell.getAttribute("data-search") || "";
          var matchStatus = activeIPAMFilter === "all" || status === activeIPAMFilter;
          var matchQ = !q || hay.indexOf(q) !== -1;
          cell.classList.toggle("dimmed", !(matchStatus && matchQ));
        });
      }

      if (ipamSearch) ipamSearch.addEventListener("input", applyIPAMFilters);
      ipamFilterBtns.forEach(function (btn) {
        btn.addEventListener("click", function () {
          activeIPAMFilter = btn.getAttribute("data-ipam-filter") || "all";
          ipamFilterBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
          applyIPAMFilters();
        });
      });

      ipamGrid.querySelectorAll(".ipam-cell").forEach(function (cell) {
        cell.addEventListener("click", function () {
          ipamGrid.querySelectorAll(".ipam-cell.selected").forEach(function (c) { c.classList.remove("selected"); });
          cell.classList.add("selected");

          var ip = cell.getAttribute("data-ip") || "";
          var status = cell.getAttribute("data-status") || "free";
          var reason = cell.getAttribute("data-reason") || "";
          var assetId = cell.getAttribute("data-asset-id") || "";
          var name = cell.getAttribute("data-name") || "";
          var vendor = cell.getAttribute("data-vendor") || "";
          var model = cell.getAttribute("data-model") || "";
          var osName = cell.getAttribute("data-os") || "";
          var mac = cell.getAttribute("data-mac") || "";
          var lastSeen = cell.getAttribute("data-last-seen") || "";

          document.getElementById("ipam-insp-empty").classList.add("hidden");
          document.getElementById("ipam-insp-details").classList.remove("hidden");
          document.getElementById("ipam-insp-ip").textContent = ip;
          document.getElementById("ipam-insp-status").textContent = status.charAt(0).toUpperCase() + status.slice(1) + (reason ? " (" + reason + ")" : "");

          var badgeWrap = document.getElementById("ipam-insp-badge");
          badgeWrap.textContent = "";
          var badge = document.createElement("span");
          badge.className = "badge " + (status === "active" ? "badge-success" : status === "offline" ? "badge-warning" : status === "reserved" ? "badge-neutral" : "badge-info");
          badge.textContent = status.toUpperCase();
          badgeWrap.appendChild(badge);

          function setRow(rowId, valId, val) {
            var row = document.getElementById(rowId);
            var el = document.getElementById(valId);
            if (!row || !el) return;
            row.classList.toggle("hidden", !val);
            el.textContent = val || "";
          }
          setRow("ipam-insp-row-name", "ipam-insp-name", name);
          setRow("ipam-insp-row-vendor", "ipam-insp-vendor", [vendor, model].filter(Boolean).join(" "));
          setRow("ipam-insp-row-os", "ipam-insp-os", osName);
          setRow("ipam-insp-row-mac", "ipam-insp-mac", mac);
          setRow("ipam-insp-row-seen", "ipam-insp-seen", lastSeen);
          setRow("ipam-insp-row-reason", "ipam-insp-reason", reason ? (reason === "network" ? "Subnet network address" : reason === "broadcast" ? "Subnet broadcast address" : "Excluded by target range rule") : "");

          var assetLink = document.getElementById("ipam-insp-asset-link");
          if (assetLink) {
            if (assetId) {
              assetLink.href = "/assets/" + assetId;
              assetLink.classList.remove("hidden");
            } else {
              assetLink.classList.add("hidden");
            }
          }
          var scanCidr = document.getElementById("ipam-insp-scan-cidr");
          if (scanCidr) scanCidr.value = ip + "/32";
        });
      });
    }

    // 18. Interactive SVG Topology Map
    var topoDataEl = document.getElementById("topology-data");
    var topoSvg = document.getElementById("topology-svg");
    if (topoDataEl && topoSvg) {
      initTopologyMap(topoSvg, topoDataEl);
    }

    // Switch-port table search
    var spSearch = document.getElementById("switchport-search");
    var spTable = document.getElementById("switchport-table");
    if (spSearch && spTable) {
      spSearch.addEventListener("input", function () {
        var q = spSearch.value.trim().toLowerCase();
        spTable.querySelectorAll("tbody tr[data-sp-row]").forEach(function (row) {
          var hay = row.getAttribute("data-search") || "";
          row.classList.toggle("hidden", !!q && hay.indexOf(q) === -1);
        });
      });
    }

    // 19. API Bearer Token Generator (one-time secret reveal)
    var tokenForm = document.getElementById("api-token-create-form");
    if (tokenForm) {
      var tokenReveal = document.getElementById("api-token-reveal");
      var tokenValEl = document.getElementById("api-token-value");
      var tokenCopyBtn = document.getElementById("api-token-copy-btn");

      if (tokenCopyBtn && tokenValEl) {
        tokenCopyBtn.addEventListener("click", function () {
          var txt = tokenValEl.textContent || "";
          if (!txt) return;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(txt).then(function () {
              showToast("API token copied to clipboard");
            });
          } else {
            showToast("Copy manually from the box above");
          }
        });
      }

      tokenForm.addEventListener("submit", function (e) {
        e.preventDefault();
        var submitBtn = tokenForm.querySelector("button[type='submit']");
        if (submitBtn) submitBtn.disabled = true;

        var body = new URLSearchParams(new FormData(tokenForm));
        fetch(tokenForm.action, {
          method: "POST",
          headers: {
            "X-Requested-With": "fetch",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: body.toString()
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              if (!resp.ok) throw new Error((data && data.error) || "Failed to create token");
              return data;
            });
          })
          .then(function (data) {
            if (tokenReveal && tokenValEl) {
              tokenValEl.textContent = data.token;
              tokenReveal.classList.remove("hidden");
            }
            var emptyEl = document.getElementById("api-tokens-empty");
            var tbl = document.getElementById("api-tokens-table");
            if (data.record && tbl) {
              var tbody = tbl.querySelector("tbody");
              var tr = document.createElement("tr");
              var scopeHTML = (data.record.scopes || []).map(function (s) {
                return '<span class="tag-pill">' + escapeHTML(s) + '</span>';
              }).join("");
              tr.innerHTML =
                "<td><strong>" + escapeHTML(data.record.name) + "</strong></td>" +
                '<td class="mono muted">' + escapeHTML(data.record.token_prefix) + "</td>" +
                '<td><div class="tag-list">' + scopeHTML + "</div></td>" +
                '<td class="muted">Never</td>' +
                '<td class="muted">' + (data.record.expires_at ? escapeHTML(data.record.expires_at.slice(0, 10)) : "Never") + "</td>" +
                '<td><span class="badge badge-success">Active</span></td>' +
                '<td class="text-right muted" style="font-size:0.78rem;">Refresh to manage</td>';
              if (tbody) tbody.insertBefore(tr, tbody.firstChild);
            } else if (emptyEl) {
              emptyEl.textContent = "Token created! Copy the token above, then refresh to manage tokens.";
            }
            tokenForm.reset();
            showToast("API token created — copy it now!");
          })
          .catch(function (err) {
            showToast(err.message || "Could not create API token");
          })
          .finally(function () {
            if (submitBtn) submitBtn.disabled = false;
          });
      });
    }

    // 20. Single Sign-On (Entra ID & OIDC / OAuth2) Settings helpers
    var ssoTypeSelect = document.getElementById("sso-provider-type");
    var ssoNameInput = document.getElementById("sso-name");
    var ssoSlugInput = document.getElementById("sso-slug");
    var ssoTenantWrap = document.getElementById("sso-tenant-wrap");
    var ssoIssuerWrap = document.getElementById("sso-issuer-wrap");
    var ssoIssuerInput = document.getElementById("sso-issuer-url");
    var ssoScopesInput = document.getElementById("sso-scopes");
    var ssoHintBox = document.getElementById("sso-hint-box");
    var ssoCallbackPreview = document.getElementById("sso-callback-preview");
    var ssoCallbackCopyBtn = document.getElementById("sso-callback-copy-btn");

    var ssoPresets = {
      entra: {
        name: "Microsoft Entra ID",
        slug: "entra",
        issuerPlaceholder: "https://login.microsoftonline.com/<tenant-id>/v2.0",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email",
        showTenant: true,
        showIssuer: true,
        hint: "In <strong>Microsoft Entra ID</strong> → App registrations → New registration, add the Redirect URI below as a <strong>Web</strong> platform redirect URI, then create a Client Secret under Certificates &amp; secrets."
      },
      google: {
        name: "Google Workspace",
        slug: "google",
        issuerPlaceholder: "https://accounts.google.com",
        issuerDefault: "https://accounts.google.com",
        scopesPlaceholder: "openid, profile, email",
        showTenant: false,
        showIssuer: true,
        hint: "In <strong>Google Cloud Console</strong> → APIs &amp; Services → Credentials → Create OAuth client ID (Web application), add the Redirect URI below. <strong>Required:</strong> specify Allowed Domains or Allowed Emails."
      },
      okta: {
        name: "Okta",
        slug: "okta",
        issuerPlaceholder: "https://your-org.okta.com/oauth2/default",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email, groups",
        showTenant: false,
        showIssuer: true,
        hint: "In <strong>Okta Admin</strong> → Applications → Create App Integration → OIDC (Web Application), add the Redirect URI below and copy your Client ID, Secret, and Authorization Server Issuer URL."
      },
      keycloak: {
        name: "Keycloak",
        slug: "keycloak",
        issuerPlaceholder: "https://auth.example.com/realms/your-realm",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email",
        showTenant: false,
        showIssuer: true,
        hint: "In <strong>Keycloak</strong> → Clients → Create OpenID Connect client (Client authentication ON), add the Redirect URI below. Both <code>groups</code> and <code>realm_access.roles</code> claims are supported."
      },
      auth0: {
        name: "Auth0",
        slug: "auth0",
        issuerPlaceholder: "https://your-tenant.auth0.com",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email",
        showTenant: false,
        showIssuer: true,
        hint: "In <strong>Auth0 Dashboard</strong> → Applications → Regular Web Application, add the Redirect URI below to Allowed Callback URLs."
      },
      authentik: {
        name: "Authentik",
        slug: "authentik",
        issuerPlaceholder: "https://authentik.example.com/application/o/openbadger/",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email",
        showTenant: false,
        showIssuer: true,
        hint: "In <strong>Authentik</strong> → Applications → Providers → OAuth2/OpenID Provider, add the Redirect URI below and copy the Provider's OpenID Issuer URL."
      },
      github: {
        name: "GitHub",
        slug: "github",
        issuerPlaceholder: "https://github.com",
        issuerDefault: "",
        scopesPlaceholder: "read:user, user:email, read:org",
        showTenant: false,
        showIssuer: false,
        hint: "In <strong>GitHub</strong> → Settings → Developer settings → OAuth Apps → New OAuth App, set Authorization callback URL to the URI below. <strong>Required:</strong> specify Allowed Emails or Allowed Groups (GitHub org logins)."
      },
      oidc: {
        name: "OpenID Connect",
        slug: "oidc",
        issuerPlaceholder: "https://idp.example.com",
        issuerDefault: "",
        scopesPlaceholder: "openid, profile, email",
        showTenant: false,
        showIssuer: true,
        hint: "Compatible with any <strong>OIDC 1.0</strong> provider (Authelia, Pocket ID, Zitadel, OneLogin, JumpCloud, Ping Identity, AWS Cognito, GitLab, etc.). Add the Redirect URI below and enter your Issuer URL."
      }
    };

    function updateSSOCallbackPreview() {
      if (!ssoCallbackPreview) return;
      var base = ssoCallbackPreview.getAttribute("data-base-url") || window.location.origin;
      var rawSlug = (ssoSlugInput && ssoSlugInput.value.trim()) || (ssoTypeSelect && ssoTypeSelect.value) || "sso";
      var cleanSlug = rawSlug.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "sso";
      ssoCallbackPreview.textContent = base + "/auth/sso/" + cleanSlug + "/callback";
    }

    function applySSOPreset(userChanged) {
      if (!ssoTypeSelect) return;
      var preset = ssoPresets[ssoTypeSelect.value] || ssoPresets.oidc;
      if (ssoTenantWrap) ssoTenantWrap.classList.toggle("hidden", !preset.showTenant);
      if (ssoIssuerWrap) ssoIssuerWrap.classList.toggle("hidden", !preset.showIssuer);
      if (ssoIssuerInput) {
        ssoIssuerInput.placeholder = preset.issuerPlaceholder;
        if (userChanged) {
          ssoIssuerInput.value = preset.issuerDefault;
        }
      }
      if (ssoScopesInput) ssoScopesInput.placeholder = preset.scopesPlaceholder;
      if (ssoNameInput && (userChanged || !ssoNameInput.value.trim())) {
        ssoNameInput.placeholder = preset.name;
        if (userChanged) ssoNameInput.value = preset.name;
      }
      if (ssoSlugInput && (userChanged || !ssoSlugInput.value.trim())) {
        ssoSlugInput.placeholder = preset.slug;
        if (userChanged) ssoSlugInput.value = preset.slug;
      }
      if (ssoHintBox) ssoHintBox.innerHTML = preset.hint;
      updateSSOCallbackPreview();
    }

    if (ssoTypeSelect) {
      ssoTypeSelect.addEventListener("change", function () { applySSOPreset(true); });
      applySSOPreset(false);
    }
    if (ssoSlugInput) {
      ssoSlugInput.addEventListener("input", updateSSOCallbackPreview);
    }

    function copyTextToClipboard(text, successMsg) {
      if (!text) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          showToast(successMsg || "Copied to clipboard");
        }).catch(function () {
          showToast("Copy manually: " + text);
        });
      } else {
        showToast("Copy manually: " + text);
      }
    }

    if (ssoCallbackCopyBtn && ssoCallbackPreview) {
      ssoCallbackCopyBtn.addEventListener("click", function () {
        copyTextToClipboard(ssoCallbackPreview.textContent || "", "Redirect URI copied to clipboard");
      });
    }

    document.querySelectorAll(".copy-btn[data-copy-text]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        copyTextToClipboard(btn.getAttribute("data-copy-text") || "", "Callback URI copied to clipboard");
      });
    });

    document.querySelectorAll(".sso-test-btn[data-sso-test-id]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var id = btn.getAttribute("data-sso-test-id");
        var resultBox = document.getElementById("sso-test-result");
        var origText = btn.textContent;
        btn.disabled = true;
        btn.textContent = "Testing...";

        fetch("/settings/sso/test", {
          method: "POST",
          headers: {
            "X-Requested-With": "fetch",
            "Accept": "application/json",
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ id: id })
        })
          .then(function (resp) { return resp.json(); })
          .then(function (data) {
            if (!resultBox) return;
            resultBox.classList.remove("hidden");
            var cls = data.ok ? "alert alert-success" : "alert alert-danger";
            var details = data.ok && data.issuer ? " — Issuer: " + escapeHTML(data.issuer) : "";
            resultBox.innerHTML = '<div class="' + cls + '" style="margin:0;"><span>' + escapeHTML(data.message || (data.ok ? "Discovery succeeded." : "Discovery failed.")) + details + "</span></div>";
          })
          .catch(function (err) {
            if (!resultBox) return;
            resultBox.classList.remove("hidden");
            resultBox.innerHTML = '<div class="alert alert-danger" style="margin:0;"><span>Discovery test error: ' + escapeHTML(err.message || "network error") + "</span></div>";
          })
          .finally(function () {
            btn.disabled = false;
            btn.textContent = origText;
          });
      });
    });

    // 21. Local Accounts Authenticator MFA Enrollment & Password Reset
    var mfaPanel = document.getElementById("mfa-enroll-panel");
    var mfaScanStep = document.getElementById("mfa-enroll-step-scan");
    var mfaRecoveryStep = document.getElementById("mfa-enroll-step-recovery");
    var mfaUserLabel = document.getElementById("mfa-enroll-username");
    var mfaQRImg = document.getElementById("mfa-qr-img");
    var mfaSecretEl = document.getElementById("mfa-secret-key");
    var mfaSecretCopy = document.getElementById("mfa-secret-copy");
    var mfaUserIdInput = document.getElementById("mfa-confirm-userid");
    var mfaConfirmForm = document.getElementById("mfa-confirm-form");
    var mfaConfirmError = document.getElementById("mfa-confirm-error");
    var mfaRecoveryGrid = document.getElementById("mfa-recovery-codes");
    var mfaRecoveryCopy = document.getElementById("mfa-recovery-copy");
    var mfaRecoveryDone = document.getElementById("mfa-recovery-done");
    var mfaCloseBtn = document.getElementById("mfa-enroll-close");
    var lastRecoveryCodesText = "";

    if (mfaCloseBtn && mfaPanel) {
      mfaCloseBtn.addEventListener("click", function () {
        mfaPanel.classList.add("hidden");
      });
    }
    if (mfaRecoveryDone) {
      mfaRecoveryDone.addEventListener("click", function () {
        window.location.href = "/settings?tab=auth";
      });
    }
    if (mfaSecretCopy && mfaSecretEl) {
      mfaSecretCopy.addEventListener("click", function () {
        copyTextToClipboard(mfaSecretEl.textContent || "", "Setup key copied to clipboard");
      });
    }
    if (mfaRecoveryCopy) {
      mfaRecoveryCopy.addEventListener("click", function () {
        copyTextToClipboard(lastRecoveryCodesText, "Recovery codes copied to clipboard");
      });
    }

    document.querySelectorAll(".mfa-setup-btn[data-mfa-user-id]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var uid = btn.getAttribute("data-mfa-user-id");
        var uname = btn.getAttribute("data-mfa-username") || "";
        var origText = btn.textContent;
        btn.disabled = true;
        btn.textContent = "Loading...";

        fetch("/settings/local-users/mfa/start", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({ id: uid })
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              if (!resp.ok || !data.ok) throw new Error((data && data.error) || "Could not start MFA setup");
              return data.setup;
            });
          })
          .then(function (setup) {
            if (!mfaPanel) return;
            if (mfaUserLabel) mfaUserLabel.textContent = setup.username || uname;
            if (mfaQRImg) mfaQRImg.src = setup.qr_data_uri;
            if (mfaSecretEl) mfaSecretEl.textContent = setup.secret_formatted;
            if (mfaUserIdInput) mfaUserIdInput.value = setup.user_id;
            if (mfaConfirmError) mfaConfirmError.classList.add("hidden");
            if (mfaScanStep) mfaScanStep.classList.remove("hidden");
            if (mfaRecoveryStep) mfaRecoveryStep.classList.add("hidden");
            mfaPanel.classList.remove("hidden");
            mfaPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
            var codeIn = document.getElementById("mfa-confirm-code");
            if (codeIn) { codeIn.value = ""; codeIn.focus(); }
          })
          .catch(function (err) {
            showToast(err.message || "Could not start MFA setup");
          })
          .finally(function () {
            btn.disabled = false;
            btn.textContent = origText;
          });
      });
    });

    if (mfaConfirmForm) {
      mfaConfirmForm.addEventListener("submit", function (e) {
        e.preventDefault();
        var btn = document.getElementById("mfa-confirm-btn");
        var codeIn = document.getElementById("mfa-confirm-code");
        if (btn) btn.disabled = true;
        if (mfaConfirmError) mfaConfirmError.classList.add("hidden");

        fetch("/settings/local-users/mfa/confirm", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({
            id: mfaUserIdInput ? mfaUserIdInput.value : "",
            code: codeIn ? codeIn.value.trim() : ""
          })
        })
          .then(function (resp) {
            return resp.json().then(function (data) {
              if (!resp.ok || !data.ok) throw new Error((data && data.error) || "Verification failed");
              return data;
            });
          })
          .then(function (data) {
            var codes = data.recovery_codes || [];
            lastRecoveryCodesText = codes.join("\n");
            if (mfaRecoveryGrid) {
              mfaRecoveryGrid.innerHTML = codes.map(function (c) {
                return '<code class="recovery-code-item mono">' + escapeHTML(c) + "</code>";
              }).join("");
            }
            if (mfaScanStep) mfaScanStep.classList.add("hidden");
            if (mfaRecoveryStep) mfaRecoveryStep.classList.remove("hidden");
            showToast("Authenticator MFA enabled! Save your recovery codes.");
          })
          .catch(function (err) {
            if (mfaConfirmError) {
              mfaConfirmError.textContent = err.message || "Invalid verification code.";
              mfaConfirmError.classList.remove("hidden");
            }
          })
          .finally(function () {
            if (btn) btn.disabled = false;
          });
      });
    }

    document.querySelectorAll(".local-pw-toggle-btn[data-pw-target]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var row = document.getElementById(btn.getAttribute("data-pw-target"));
        if (row) row.classList.toggle("hidden");
      });
    });
  });

  function escapeHTML(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function initTopologyMap(svg, dataEl) {
    var graph;
    try {
      graph = JSON.parse(dataEl.textContent || "{}");
    } catch (e) {
      return;
    }
    var nodes = graph.nodes || [];
    var edges = graph.edges || [];
    var ns = "http://www.w3.org/2000/svg";

    if (nodes.length === 0) {
      var emptyText = document.createElementNS(ns, "text");
      emptyText.setAttribute("x", "500");
      emptyText.setAttribute("y", "280");
      emptyText.setAttribute("text-anchor", "middle");
      emptyText.setAttribute("fill", "#64748b");
      emptyText.setAttribute("font-size", "14");
      emptyText.textContent = "No devices discovered yet. Run a scan to populate the topology map.";
      svg.appendChild(emptyText);
      return;
    }

    var nodeById = {};
    var adjacency = {};
    nodes.forEach(function (n) {
      nodeById[n.id] = n;
      adjacency[n.id] = [];
    });
    edges.forEach(function (e) {
      if (nodeById[e.source] && nodeById[e.target]) {
        adjacency[e.source].push({ peer: e.target, edge: e });
        adjacency[e.target].push({ peer: e.source, edge: e });
      }
    });

    // Layout: Tier 0/1 hubs centered horizontally across the top/middle,
    // attached endpoints fanned out neatly beneath/around their parent hub.
    var pos = {};
    var hubs = nodes.filter(function (n) { return n.tier <= 1 || n.role === "switch" || n.role === "router" || n.role === "subnet"; });
    var leaves = nodes.filter(function (n) { return hubs.indexOf(n) === -1; });

    var width = 1000;
    var height = 540;
    if (hubs.length === 0) {
      var cols = Math.ceil(Math.sqrt(nodes.length));
      var spacingX = Math.max(120, Math.min(200, (width - 120) / Math.max(cols, 1)));
      var spacingY = 95;
      nodes.forEach(function (n, idx) {
        var r = Math.floor(idx / cols);
        var c = idx % cols;
        pos[n.id] = { x: 110 + c * spacingX, y: 90 + r * spacingY };
      });
    } else {
      var hubStep = width / (hubs.length + 1);
      var hubY = leaves.length > 0 ? 150 : height / 2;
      hubs.forEach(function (h, i) {
        pos[h.id] = { x: hubStep * (i + 1), y: hubY + (i % 2 === 1 && hubs.length > 3 ? 45 : 0) };
      });

      var childrenByHub = {};
      var orphans = [];
      leaves.forEach(function (leaf) {
        var neighbors = adjacency[leaf.id] || [];
        var parentHub = null;
        for (var i = 0; i < neighbors.length; i++) {
          if (pos[neighbors[i].peer]) {
            parentHub = neighbors[i].peer;
            break;
          }
        }
        if (parentHub) {
          if (!childrenByHub[parentHub]) childrenByHub[parentHub] = [];
          childrenByHub[parentHub].push(leaf);
        } else {
          orphans.push(leaf);
        }
      });

      Object.keys(childrenByHub).forEach(function (hubId) {
        var kids = childrenByHub[hubId];
        var center = pos[hubId];
        var perRow = Math.min(6, Math.max(3, Math.ceil(Math.sqrt(kids.length * 1.6))));
        var cellW = 128;
        var cellH = 88;
        kids.forEach(function (kid, idx) {
          var row = Math.floor(idx / perRow);
          var col = idx % perRow;
          var rowCount = Math.min(perRow, kids.length - row * perRow);
          var startX = center.x - ((rowCount - 1) * cellW) / 2;
          pos[kid.id] = {
            x: startX + col * cellW,
            y: center.y + 150 + row * cellH
          };
        });
      });

      if (orphans.length > 0) {
        var oCols = Math.min(7, orphans.length);
        var oStartX = width / 2 - ((oCols - 1) * 124) / 2;
        orphans.forEach(function (o, idx) {
          pos[o.id] = {
            x: oStartX + (idx % oCols) * 124,
            y: 430 + Math.floor(idx / oCols) * 84
          };
        });
      }
    }

    var viewport = document.createElementNS(ns, "g");
    svg.appendChild(viewport);

    var edgeLayer = document.createElementNS(ns, "g");
    var nodeLayer = document.createElementNS(ns, "g");
    viewport.appendChild(edgeLayer);
    viewport.appendChild(nodeLayer);

    var pan = { x: 0, y: 0 };
    var scale = 1;
    function applyTransform() {
      viewport.setAttribute("transform", "translate(" + pan.x + "," + pan.y + ") scale(" + scale + ")");
      var zLabel = document.getElementById("topo-zoom-label");
      if (zLabel) zLabel.textContent = Math.round(scale * 100) + "%";
    }

    var edgeEls = [];
    edges.forEach(function (e) {
      if (!pos[e.source] || !pos[e.target]) return;
      var line = document.createElementNS(ns, "line");
      line.setAttribute("class", "topology-edge edge-" + (e.kind || "subnet"));
      line.setAttribute("data-source", e.source);
      line.setAttribute("data-target", e.target);
      edgeLayer.appendChild(line);

      var label = null;
      if (e.source_port) {
        label = document.createElementNS(ns, "text");
        label.setAttribute("class", "topology-edge-label");
        label.setAttribute("text-anchor", "middle");
        label.textContent = e.source_port + (e.vlan ? " v" + e.vlan : "");
        edgeLayer.appendChild(label);
      }
      edgeEls.push({ edge: e, line: line, label: label });
    });

    function updateEdgeCoords() {
      edgeEls.forEach(function (item) {
        var a = pos[item.edge.source];
        var b = pos[item.edge.target];
        item.line.setAttribute("x1", a.x);
        item.line.setAttribute("y1", a.y);
        item.line.setAttribute("x2", b.x);
        item.line.setAttribute("y2", b.y);
        if (item.label) {
          item.label.setAttribute("x", (a.x + b.x) / 2);
          item.label.setAttribute("y", (a.y + b.y) / 2 - 4);
        }
      });
    }

    function nodeColors(n) {
      if (n.role === "switch" || n.role === "router") return { fill: "#eff6ff", stroke: "#2563eb" };
      if (n.role === "subnet") return { fill: "#f1f5f9", stroke: "#64748b" };
      if (n.online) return { fill: "#ecfdf5", stroke: "#059669" };
      return { fill: "#fffbeb", stroke: "#d97706" };
    }

    var nodeEls = {};
    var selectedNodeId = null;

    function selectNode(node) {
      selectedNodeId = node.id;
      var connected = {};
      connected[node.id] = true;
      (adjacency[node.id] || []).forEach(function (a) { connected[a.peer] = true; });

      Object.keys(nodeEls).forEach(function (id) {
        nodeEls[id].classList.toggle("selected", id === node.id);
        nodeEls[id].classList.toggle("dimmed", !connected[id]);
      });
      edgeEls.forEach(function (item) {
        var hit = item.edge.source === node.id || item.edge.target === node.id;
        item.line.classList.toggle("highlighted", hit);
        item.line.classList.toggle("dimmed", !hit);
      });

      document.getElementById("topo-insp-empty").classList.add("hidden");
      document.getElementById("topo-insp-details").classList.remove("hidden");
      document.getElementById("topo-insp-title").textContent = node.label;
      document.getElementById("topo-insp-subtitle").textContent = node.online ? "Online" : (node.role === "subnet" ? "Subnet Group" : "Offline / External");
      document.getElementById("topo-insp-role").textContent = (node.role || "endpoint").toUpperCase();

      function setRow(rowId, valId, val) {
        var row = document.getElementById(rowId);
        var el = document.getElementById(valId);
        if (!row || !el) return;
        row.classList.toggle("hidden", !val);
        el.textContent = val || "";
      }
      setRow("topo-insp-row-ip", "topo-insp-ip", node.ip || "");
      setRow("topo-insp-row-mac", "topo-insp-mac", node.mac || "");
      setRow("topo-insp-row-vendor", "topo-insp-vendor", [node.vendor, node.model].filter(Boolean).join(" "));
      setRow("topo-insp-row-port", "topo-insp-port", node.switch_port ? (node.switch_name + " · " + node.switch_port + (node.vlan ? " (VLAN " + node.vlan + ")" : "")) : "");

      var nbrBox = document.getElementById("topo-insp-neighbors");
      nbrBox.textContent = "";
      var nbrs = adjacency[node.id] || [];
      if (nbrs.length === 0) {
        nbrBox.textContent = "None";
      } else {
        nbrs.slice(0, 12).forEach(function (entry) {
          var peer = nodeById[entry.peer];
          if (!peer) return;
          var line = document.createElement("div");
          line.textContent = peer.label + " (" + (entry.edge.protocol || "").toUpperCase() + (entry.edge.source_port ? " · " + entry.edge.source_port : "") + ")";
          nbrBox.appendChild(line);
        });
      }

      var link = document.getElementById("topo-insp-asset-link");
      if (link) {
        if (node.asset_id) {
          link.href = "/assets/" + node.asset_id;
          link.classList.remove("hidden");
        } else {
          link.classList.add("hidden");
        }
      }
    }

    function clearSelection() {
      selectedNodeId = null;
      Object.keys(nodeEls).forEach(function (id) {
        nodeEls[id].classList.remove("selected", "dimmed");
      });
      edgeEls.forEach(function (item) {
        item.line.classList.remove("highlighted", "dimmed");
      });
    }

    nodes.forEach(function (n) {
      var p = pos[n.id];
      var g = document.createElementNS(ns, "g");
      g.setAttribute("class", "topology-node");
      g.setAttribute("transform", "translate(" + p.x + "," + p.y + ")");

      var colors = nodeColors(n);
      var isHub = n.role === "switch" || n.role === "router" || n.role === "subnet";
      if (isHub) {
        var rect = document.createElementNS(ns, "rect");
        rect.setAttribute("x", "-52");
        rect.setAttribute("y", "-20");
        rect.setAttribute("width", "104");
        rect.setAttribute("height", "40");
        rect.setAttribute("rx", n.role === "subnet" ? "20" : "8");
        rect.setAttribute("fill", colors.fill);
        rect.setAttribute("stroke", colors.stroke);
        rect.setAttribute("stroke-width", "2");
        g.appendChild(rect);
      } else {
        var c = document.createElementNS(ns, "circle");
        c.setAttribute("r", "16");
        c.setAttribute("fill", colors.fill);
        c.setAttribute("stroke", colors.stroke);
        c.setAttribute("stroke-width", "2");
        g.appendChild(c);
      }

      var shortLabel = (n.label || n.ip || "?").length > 15 ? (n.label || n.ip).slice(0, 14) + "…" : (n.label || n.ip);
      var txt = document.createElementNS(ns, "text");
      txt.setAttribute("class", "topology-node-label");
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("y", isHub ? "2" : "30");
      txt.textContent = shortLabel;
      g.appendChild(txt);

      if (n.ip && n.ip !== n.label) {
        var sub = document.createElementNS(ns, "text");
        sub.setAttribute("class", "topology-node-sub");
        sub.setAttribute("text-anchor", "middle");
        sub.setAttribute("y", isHub ? "14" : "42");
        sub.textContent = n.ip;
        g.appendChild(sub);
      }

      var dragging = false;
      var moved = false;
      var startPt = { x: 0, y: 0 };
      g.addEventListener("mousedown", function (e) {
        e.stopPropagation();
        dragging = true;
        moved = false;
        startPt = { x: e.clientX, y: e.clientY };
      });
      window.addEventListener("mousemove", function (e) {
        if (!dragging) return;
        var dx = (e.clientX - startPt.x) / scale;
        var dy = (e.clientY - startPt.y) / scale;
        if (Math.abs(dx) > 2 || Math.abs(dy) > 2) moved = true;
        pos[n.id].x += dx;
        pos[n.id].y += dy;
        startPt = { x: e.clientX, y: e.clientY };
        g.setAttribute("transform", "translate(" + pos[n.id].x + "," + pos[n.id].y + ")");
        updateEdgeCoords();
      });
      window.addEventListener("mouseup", function () {
        if (dragging && !moved) {
          selectNode(n);
        }
        dragging = false;
      });

      nodeLayer.appendChild(g);
      nodeEls[n.id] = g;
    });

    updateEdgeCoords();
    applyTransform();

    // Panning on SVG background
    var panning = false;
    var panStart = { x: 0, y: 0 };
    var panMoved = false;
    svg.addEventListener("mousedown", function (e) {
      if (e.target === svg) {
        panning = true;
        panMoved = false;
        panStart = { x: e.clientX - pan.x, y: e.clientY - pan.y };
      }
    });
    window.addEventListener("mousemove", function (e) {
      if (!panning) return;
      panMoved = true;
      pan.x = e.clientX - panStart.x;
      pan.y = e.clientY - panStart.y;
      applyTransform();
    });
    window.addEventListener("mouseup", function () {
      if (panning && !panMoved && selectedNodeId) {
        clearSelection();
      }
      panning = false;
    });

    // Zoom wheel & buttons
    svg.addEventListener("wheel", function (e) {
      e.preventDefault();
      var delta = e.deltaY < 0 ? 1.12 : 0.89;
      scale = Math.max(0.35, Math.min(2.8, scale * delta));
      applyTransform();
    }, { passive: false });

    var zIn = document.getElementById("topo-zoom-in");
    var zOut = document.getElementById("topo-zoom-out");
    var zReset = document.getElementById("topo-reset-btn");
    if (zIn) zIn.addEventListener("click", function () { scale = Math.min(2.8, scale * 1.2); applyTransform(); });
    if (zOut) zOut.addEventListener("click", function () { scale = Math.max(0.35, scale / 1.2); applyTransform(); });
    if (zReset) zReset.addEventListener("click", function () { pan = { x: 0, y: 0 }; scale = 1; applyTransform(); });
  }

  function showToast(message) {
    var container = document.getElementById("toast-container");
    if (!container) return;
    var toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(function () {
      toast.remove();
    }, 2400);
  }
})();
