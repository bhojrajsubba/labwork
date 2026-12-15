/* Branding logo upload for the Meridian workspace settings page. */
(function () {
  "use strict";

  const form = document.getElementById("logo-form");
  if (!form) {
    return;
  }

  const dropzone = document.getElementById("upload-dropzone");
  const fileInput = document.getElementById("logo-input");
  const fileName = document.getElementById("selected-file");
  const submitButton = document.getElementById("upload-button");
  const status = document.getElementById("upload-status");
  const preview = document.getElementById("logo-preview");
  const altText = document.getElementById("alt-text");
  const metaFormat = document.getElementById("meta-format");
  const metaDimensions = document.getElementById("meta-dimensions");
  const metaUpdated = document.getElementById("meta-updated");
  const metaSource = document.getElementById("meta-source");

  function setStatus(message, kind) {
    status.hidden = false;
    status.className = "alert upload-status " + (kind === "error" ? "alert-error" : "alert-success");
    status.textContent = message;
  }

  function clearStatus() {
    status.hidden = true;
    status.textContent = "";
  }

  function describeSelection() {
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      fileName.textContent = "No file selected yet.";
      return;
    }
    const sizeKb = Math.max(1, Math.round(file.size / 1024));
    fileName.textContent = file.name + " (" + sizeKb + " KB)";
  }

  function showAltText(value) {
    const text = (value || "").trim();
    if (!text) {
      altText.textContent = "No title metadata was found in this file.";
      altText.classList.add("is-empty");
      return;
    }
    altText.textContent = text;
    altText.classList.remove("is-empty");
  }

  fileInput.addEventListener("change", function () {
    clearStatus();
    describeSelection();
  });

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
    if (files && files.length > 0) {
      fileInput.files = files;
      clearStatus();
      describeSelection();
    }
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();

    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      setStatus("Choose a PNG, JPEG, or SVG file first.", "error");
      return;
    }

    clearStatus();
    submitButton.disabled = true;
    submitButton.textContent = "Uploading...";

    const payload = new FormData();
    payload.append("logo", file, file.name);

    try {
      const response = await fetch("/api/branding/logo", {
        method: "POST",
        body: payload,
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });

      let data = {};
      try {
        data = await response.json();
      } catch (parseError) {
        data = {};
      }

      if (!response.ok || !data.ok) {
        setStatus(data.error || "The logo could not be uploaded.", "error");
        return;
      }

      const versionedUrl = data.logo_url + "?v=" + Date.now();
      preview.src = versionedUrl;
      preview.alt = data.title || "Workspace logo";
      showAltText(data.title);
      metaFormat.textContent = (data.format || "").toUpperCase();
      metaDimensions.textContent = data.width + " x " + data.height;
      metaUpdated.textContent = data.updated_at || "Just now";
      metaSource.textContent = data.original_name || "Uploaded file";
      setStatus("Workspace logo updated. The preview and alt text now match the uploaded file.", "success");
      fileInput.value = "";
      fileName.textContent = "No file selected yet.";
    } catch (error) {
      setStatus("The upload could not reach the server. Check your connection and try again.", "error");
    } finally {
      submitButton.disabled = false;
      submitButton.textContent = "Upload logo";
    }
  });

  describeSelection();
  showAltText(altText.textContent);
})();
