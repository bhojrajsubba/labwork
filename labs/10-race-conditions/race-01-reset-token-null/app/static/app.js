/* OrbitDesk small UI interactions */
(function () {
  "use strict";

  // Mobile sidebar toggle
  document.querySelectorAll("[data-sidebar-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var sidebar = document.getElementById("sidebar");
      if (sidebar) sidebar.classList.toggle("is-open");
    });
  });

  // Ticket status filter chips
  var filterChips = document.querySelectorAll("[data-filter]");
  if (filterChips.length) {
    var rows = document.querySelectorAll(".ticket-table tbody tr");
    filterChips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        var filter = chip.getAttribute("data-filter");
        filterChips.forEach(function (item) {
          item.classList.toggle("is-active", item === chip);
        });
        rows.forEach(function (row) {
          var status = row.getAttribute("data-status");
          row.classList.toggle("is-hidden", filter !== "all" && status !== filter);
        });
      });
    });
  }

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
})();
