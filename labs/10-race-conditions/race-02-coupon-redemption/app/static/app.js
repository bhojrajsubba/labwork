/* Perkwise UI interactions + live wallet polling */
(function () {
  "use strict";

  var POLL_MS = 750;

  function formatMoney(cents) {
    var value = (Number(cents) || 0) / 100;
    return "$" + value.toLocaleString("en-US", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  }

  function capitalize(value) {
    var text = String(value || "");
    return text.charAt(0).toUpperCase() + text.slice(1);
  }

  function reasonLabel(value) {
    return String(value || "").replace(/_/g, " ");
  }

  function formatTime(iso) {
    if (!iso) return "—";
    var date = new Date(iso);
    if (isNaN(date.getTime())) return "—";
    var formatted = date.toLocaleString("en-US", {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      timeZone: "UTC"
    });
    return formatted + " UTC";
  }

  function showFlash(message, kind) {
    var flash = document.querySelector("[data-flash]");
    if (!flash) {
      window.alert(message);
      return;
    }
    flash.textContent = message;
    flash.className = "alert " + (kind === "success" ? "alert-success" : "alert-error");
    flash.hidden = false;
  }

  // Mobile sidebar toggle
  document.querySelectorAll("[data-sidebar-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var sidebar = document.getElementById("sidebar");
      if (sidebar) sidebar.classList.toggle("is-open");
    });
  });

  // Copy buttons
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var value = button.getAttribute("data-copy") || "";
      var original = button.textContent;
      var done = function () {
        button.textContent = "Copied";
        window.setTimeout(function () {
          button.textContent = original;
        }, 1400);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done, function () {
          fallbackCopy(value);
          done();
        });
      } else {
        fallbackCopy(value);
        done();
      }
    });
  });

  function fallbackCopy(value) {
    var input = document.createElement("textarea");
    input.value = value;
    input.setAttribute("readonly", "");
    input.style.position = "absolute";
    input.style.left = "-9999px";
    document.body.appendChild(input);
    input.select();
    try {
      document.execCommand("copy");
    } catch (error) {
      /* clipboard unavailable */
    }
    document.body.removeChild(input);
  }

  // -------------------------------------------------------------------------
  // Live wallet rendering
  // -------------------------------------------------------------------------

  function buildEmptyState() {
    var wrap = document.createElement("div");
    wrap.className = "empty-state";
    var icon = document.createElement("span");
    icon.className = "empty-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "✦";
    var title = document.createElement("strong");
    title.textContent = "No redemptions yet";
    var copy = document.createElement("p");
    copy.textContent = "Apply WELCOME50 above and watch the promo review land here.";
    wrap.appendChild(icon);
    wrap.appendChild(title);
    wrap.appendChild(copy);
    return wrap;
  }

  function buildRedemptionRow(item) {
    var row = document.createElement("article");
    row.className = "redeem-row";
    row.setAttribute("data-redemption-id", String(item.id));

    var badge = document.createElement("span");
    badge.className = "status-badge status-" + item.status;
    badge.textContent = capitalize(item.status);

    var main = document.createElement("div");
    main.className = "redeem-row-main";

    var title = document.createElement("strong");
    title.appendChild(document.createTextNode((item.code || "") + " "));
    var amount = document.createElement("span");
    amount.className = "redeem-amount";
    amount.textContent = "+" + formatMoney(item.amount_cents);
    title.appendChild(amount);
    main.appendChild(title);

    var meta = document.createElement("span");
    var line = "#" + item.id + " · requested " + formatTime(item.created_at);
    if (item.processed_at) {
      line += " · finished " + formatTime(item.processed_at);
    }
    meta.textContent = line;
    main.appendChild(meta);

    if (item.reason) {
      var reason = document.createElement("span");
      reason.className = "redeem-reason";
      reason.textContent = reasonLabel(item.reason);
      main.appendChild(reason);
    } else if (item.status === "pending" || item.status === "processing") {
      var waiting = document.createElement("span");
      waiting.className = "redeem-reason";
      waiting.textContent = "Promo review in progress…";
      main.appendChild(waiting);
    }

    row.appendChild(badge);
    row.appendChild(main);
    return row;
  }

  function renderRedemptions(redemptions) {
    var list = document.querySelector("[data-redemption-list]");
    if (!list) return;
    list.textContent = "";
    if (!redemptions || !redemptions.length) {
      list.appendChild(buildEmptyState());
      return;
    }
    redemptions.forEach(function (item) {
      list.appendChild(buildRedemptionRow(item));
    });
  }

  function setText(selector, value) {
    document.querySelectorAll(selector).forEach(function (node) {
      node.textContent = value;
    });
  }

  function renderWallet(data) {
    if (!data) return;
    var root = document.querySelector("[data-wallet-live]");
    if (!root) return;

    var price = Number(root.getAttribute("data-membership-price")) ||
      Number((data.membership_offer || {}).price_cents) || 0;
    var walletCents = Number(data.wallet_cents) || 0;
    var counts = data.counts || {};
    var pending = Number(counts.pending) || 0;
    var processing = Number(counts.processing) || 0;
    var inReview = pending + processing;
    var shortfall = Math.max(0, price - walletCents);
    var progress = Math.min(100, Math.max(0, Number(data.membership_progress_pct) || 0));

    setText("[data-wallet-balance]", formatMoney(walletCents));
    setText("[data-review-count]", String(inReview));
    setText("[data-review-detail]", pending + " pending · " + processing + " processing");
    setText("[data-count-pending]", String(pending));
    setText("[data-count-processing]", String(processing));
    setText("[data-count-confirmed]", String(Number(counts.confirmed) || 0));
    setText("[data-count-rejected]", String(Number(counts.rejected) || 0));

    var coupon = data.coupon;
    if (coupon) {
      setText("[data-coupon-used]", String(coupon.used_count));
      setText("[data-coupon-confirmed]", String(coupon.confirmed_count));
    }

    setText("[data-membership-state]", data.membership ? "Member" : "Not yet");
    setText("[data-progress-label]", formatMoney(walletCents) + " / " + formatMoney(price));

    var bar = document.querySelector("[data-progress-bar]");
    if (bar) {
      bar.style.width = progress + "%";
      var track = bar.parentElement;
      if (track) track.setAttribute("aria-valuenow", String(progress));
    }

    var note = document.querySelector("[data-progress-note]");
    if (note) {
      if (data.membership) {
        note.textContent = "You’re in. Enjoy the circle.";
      } else if (shortfall > 0) {
        note.textContent = "You’re " + formatMoney(shortfall) + " away from joining.";
      } else {
        note.textContent = "You have enough in your wallet to join!";
      }
    }

    renderRedemptions(data.redemptions);
  }

  var walletState = { fetching: false, timer: null };

  function refreshWallet() {
    if (walletState.fetching || !document.querySelector("[data-wallet-live]")) return Promise.resolve();
    walletState.fetching = true;
    return fetch("/api/wallet", {
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    })
      .then(function (response) {
        if (!response.ok) throw new Error("wallet refresh failed");
        return response.json();
      })
      .then(function (body) {
        if (body && body.ok) renderWallet(body);
      })
      .catch(function () {
        /* keep the last rendered snapshot */
      })
      .finally(function () {
        walletState.fetching = false;
      });
  }

  function startWalletPolling() {
    if (!document.querySelector("[data-wallet-live]")) return;
    refreshWallet();
    window.clearInterval(walletState.timer);
    walletState.timer = window.setInterval(refreshWallet, POLL_MS);
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) refreshWallet();
    });
  }

  // -------------------------------------------------------------------------
  // Coupon redemption form
  // -------------------------------------------------------------------------

  var redeemForm = document.querySelector("[data-redeem-form]");
  if (redeemForm) {
    redeemForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var input = redeemForm.querySelector("[data-redeem-input]");
      var button = redeemForm.querySelector("[data-redeem-submit]");
      var code = input ? input.value.trim() : "";
      if (!code) {
        showFlash("Enter a promo code first.", "error");
        return;
      }
      var originalLabel = button ? button.textContent : "";
      if (button) {
        button.disabled = true;
        button.textContent = "Submitting…";
      }
      fetch("/api/coupons/redeem", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Accept": "application/json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ code: code })
      })
        .then(function (response) {
          return response.json().catch(function () {
            return {};
          }).then(function (body) {
            return { ok: response.ok, status: response.status, body: body };
          });
        })
        .then(function (result) {
          if (result.ok && result.body && result.body.ok) {
            showFlash(
              result.body.message || "Promo code accepted for review.",
              "success"
            );
            if (input) input.value = "";
            refreshWallet();
          } else {
            var message = (result.body && result.body.error) ||
              "Could not redeem that promo code.";
            showFlash(message, "error");
          }
        })
        .catch(function () {
          showFlash("Could not reach Perkwise. Check the lab is running and try again.", "error");
        })
        .finally(function () {
          if (button) {
            button.disabled = false;
            button.textContent = originalLabel || "Apply code";
          }
        });
    });
  }

  // -------------------------------------------------------------------------
  // Membership purchase
  // -------------------------------------------------------------------------

  var membershipForm = document.querySelector("[data-membership-form]");
  if (membershipForm) {
    membershipForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var button = membershipForm.querySelector("[data-membership-purchase]");
      var originalLabel = button ? button.textContent : "";
      if (button) {
        button.disabled = true;
        button.textContent = "Processing membership…";
      }
      fetch("/api/membership/purchase", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
      })
        .then(function (response) {
          return response.json().catch(function () {
            return {};
          }).then(function (body) {
            return { ok: response.ok, status: response.status, body: body };
          });
        })
        .then(function (result) {
          var body = result.body || {};
          if (body.ok) {
            showFlash(body.message || "Welcome to Founders’ Circle.", "success");
            window.setTimeout(function () {
              window.location.reload();
            }, 250);
            return;
          }
          var message = body.error || "Could not complete membership purchase.";
          if (body.shortfall_cents) {
            message += " You need " + formatMoney(body.shortfall_cents) + " more.";
          }
          showFlash(message, "error");
          if (button) {
            button.disabled = false;
            button.textContent = originalLabel;
          }
        })
        .catch(function () {
          showFlash("Could not reach Perkwise. Check the lab is running and try again.", "error");
          if (button) {
            button.disabled = false;
            button.textContent = originalLabel;
          }
        });
    });
  }

  startWalletPolling();
})();
