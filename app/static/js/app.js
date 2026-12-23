// Confirmation prompts live here instead of in onsubmit="..." attributes,
// because the Content-Security-Policy forbids inline event handlers.
document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) {
        return;
    }
    var message = form.getAttribute('data-confirm');
    if (message && !window.confirm(message)) {
        event.preventDefault();
    }
});
