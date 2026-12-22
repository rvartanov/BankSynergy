// Vraagt de browser om een passkey en verstuurt het antwoord met het formulier.
"use strict";
const form = document.querySelector("form[data-passkey]");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const fout = document.getElementById("passkey-fout");
  fout.hidden = true;
  try {
    const nieuw = form.dataset.passkey === "toevoegen";
    const opties = JSON.parse(form.dataset.opties);
    const sleutel = nieuw
      ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(opties) })
      : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(opties) });
    form.elements.antwoord.value = JSON.stringify(sleutel);
    form.submit();
  } catch {
    fout.hidden = false;
  }
});
