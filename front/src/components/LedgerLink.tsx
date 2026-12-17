import { linkUnavailable, LINK_LABEL, storeLink, type LedgerLink } from "../lib/transport";

/** USB / Bluetooth choice for the Ledger (remembered in localStorage). */
export function LinkPicker(props: { value: LedgerLink; onChange: (l: LedgerLink) => void; name: string }) {
  return (
    <div className="radios" role="radiogroup" aria-label="Ledger connection">
      <strong>Connection</strong>
      {(["usb", "ble"] as const).map((l) => {
        const why = linkUnavailable(l);
        return (
          <label key={l} title={why}>
            <input
              type="radio"
              name={props.name}
              checked={props.value === l}
              disabled={!!why && props.value !== l}
              onChange={() => {
                storeLink(l);
                props.onChange(l);
              }}
            />
            {LINK_LABEL[l]}
            {why ? " (not in this browser)" : ""}
          </label>
        );
      })}
    </div>
  );
}

export function BleHint() {
  return (
    <p className="hint">
      Bluetooth: Nano X, Nano Gen5, Stax or Flex (the Nano S Plus is USB only). Turn Bluetooth on in the device settings, pick the
      device in the browser window and confirm the pairing code on the device the first time. Keep it unlocked and close by.
    </p>
  );
}
