/* HireFlow product interactions for the blind OOB XXE lab. */
(function () {
  "use strict";

  const form = document.getElementById("resume-form");
  const input = document.getElementById("resume-input");
  const dropzone = document.getElementById("dropzone");
  const selectedFile = document.getElementById("selected-file");
  const statusBox = document.getElementById("upload-status");
  const uploadButton = document.getElementById("upload-button");

  function humanSize(bytes) {
    if (!bytes) return "0 KB";
    if (bytes < 1024 * 1024) return Math.max(1, Math.round(bytes / 1024)) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function describeFile(file) {
    if (!file) {
      selectedFile.textContent = "No file selected yet.";
      return;
    }
    selectedFile.textContent = file.name + " · " + humanSize(file.size);
  }

  function showStatus(message, kind) {
    if (!statusBox) return;
    statusBox.textContent = message;
    statusBox.className = "alert upload-status alert-" + kind;
    statusBox.hidden = false;
  }

  function hideStatus() {
    if (!statusBox) return;
    statusBox.hidden = true;
    statusBox.textContent = "";
  }

  if (input) {
    input.addEventListener("change", function () {
      describeFile(input.files && input.files[0]);
    });
  }

  if (dropzone && input) {
    ["dragenter", "dragover"].forEach(function (eventName) {
      dropzone.addEventListener(eventName, function (event) {
        event.preventDefault();
        dropzone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach(function (eventName) {
      dropzone.addEventListener(eventName, function (event) {
        event.preventDefault();
        dropzone.classList.remove("is-dragover");
      });
    });

    dropzone.addEventListener("drop", function (event) {
      const files = event.dataTransfer && event.dataTransfer.files;
      if (!files || !files.length) return;
      input.files = files;
      describeFile(files[0]);
    });
  }

  if (form && input && uploadButton) {
    form.addEventListener("submit", async function (event) {
      event.preventDefault();

      const file = input.files && input.files[0];
      if (!file) {
        showStatus("Choose a DOCX resume before uploading.", "error");
        return;
      }
      if (!file.name.toLowerCase().endsWith(".docx")) {
        showStatus("HireFlow currently accepts DOCX resumes only.", "error");
        return;
      }
      if (file.size > 8 * 1024 * 1024) {
        showStatus("The resume must be 8 MB or smaller.", "error");
        return;
      }

      hideStatus();
      uploadButton.disabled = true;
      uploadButton.textContent = "Uploading…";

      try {
        const response = await fetch(form.action, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        });

        if (response.status === 401 || response.redirected) {
          window.location.href = "/login";
          return;
        }

        let payload = {};
        try {
          payload = await response.json();
        } catch (_error) {
          payload = {};
        }

        if (!response.ok || !payload.ok) {
          showStatus(payload.error || "The resume could not be uploaded. Please try again.", "error");
          return;
        }

        showStatus("Resume queued. Opening the candidate record…", "info");
        const candidate = payload.candidate || {};
        if (candidate.id) {
          window.setTimeout(function () {
            window.location.href = "/app/candidates/" + encodeURIComponent(candidate.id);
          }, 650);
        } else {
          window.setTimeout(function () {
            window.location.reload();
          }, 650);
        }
      } catch (_error) {
        showStatus("The upload did not complete. Check your connection and try again.", "error");
      } finally {
        uploadButton.disabled = false;
        uploadButton.textContent = "Upload and screen";
      }
    });
  }

  const statusAnchor = document.querySelector("[data-candidate-status]");
  if (statusAnchor) {
    const candidateId = statusAnchor.getAttribute("data-candidate-id");
    const currentStatus = statusAnchor.getAttribute("data-candidate-status");
    if (candidateId && (currentStatus === "queued" || currentStatus === "processing")) {
      let attempts = 0;
      const timer = window.setInterval(async function () {
        attempts += 1;
        if (attempts > 50) {
          window.clearInterval(timer);
          return;
        }
        try {
          const response = await fetch("/api/candidates/" + encodeURIComponent(candidateId), {
            credentials: "same-origin",
            headers: { Accept: "application/json" },
          });
          if (response.status === 401) {
            window.location.href = "/login";
            return;
          }
          if (!response.ok) return;
          const payload = await response.json();
          const status = payload && payload.candidate && payload.candidate.status;
          if (status && status !== currentStatus && (status === "indexed" || status === "failed")) {
            window.clearInterval(timer);
            window.location.reload();
          }
        } catch (_error) {
          /* Keep polling through a transient network error. */
        }
      }, 1500);
    }
  }
})();
