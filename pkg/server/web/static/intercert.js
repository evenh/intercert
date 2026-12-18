// intercert.js adds three small functions to the web UI. Each page also works without it.
// - A checkbox with data-autosubmit sends its form when it changes.
// - A form with data-confirm opens a dialog with the message before it sends. The title and
//   the confirm button take the text of the submit button.
// - A button with data-copy copies its value to the clipboard.
document.addEventListener("submit", (e) => {
  const form = e.target;
  const dialog = document.getElementById("confirm");
  if (!form.dataset.confirm || form.dataset.confirmed || !dialog) {
    return;
  }
  e.preventDefault();
  const label = (e.submitter || form.querySelector("button")).textContent.trim();
  dialog.querySelector(".modal-title").textContent = label;
  dialog.querySelector(".modal-body p").textContent = form.dataset.confirm;
  dialog.querySelector("button[value=ok]").textContent = label;
  dialog.returnValue = "";
  dialog.onclose = () => {
    if (dialog.returnValue === "ok") {
      form.dataset.confirmed = "1";
      form.requestSubmit();
      delete form.dataset.confirmed;
    }
  };
  dialog.showModal();
});
document.addEventListener("click", (e) => {
  const button = e.target.closest("[data-copy]");
  if (button) {
    navigator.clipboard.writeText(button.dataset.copy);
    button.title = "Copied";
  }
});
document.addEventListener("change", (e) => {
  if (e.target.matches("[data-autosubmit]")) {
    e.target.form.requestSubmit();
  }
});
