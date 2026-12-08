(function () {
  document.addEventListener("click", function (event) {
    var button = event.target.closest(".sponsor-widget-open");
    if (!button) return;

    var widget = button.closest(".sponsor-widget");
    var frame = widget && widget.querySelector("#kofiframe");
    if (!frame || frame.getAttribute("src")) return;

    frame.src = frame.getAttribute("data-src");
    frame.hidden = false;
    button.hidden = true;
    widget.classList.add("is-open");
  });
})();
