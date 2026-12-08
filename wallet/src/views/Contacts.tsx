import { useEffect, useState, type FormEvent } from "react";
import { api, message, shorten, type Contact } from "../api";
import { Alert, Button, Card, Field } from "../ui";

/** A name for each address the wallet can put one to: saved addresses, and this wallet's other accounts. */
export type Names = Map<string, string>;

/** Loads the address book and this phrase's accounts. Both are conveniences: a failure leaves them empty. */
export function useNames(me: string | null): { contacts: Contact[]; setContacts: (list: Contact[]) => void; accounts: Contact[]; names: Names } {
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [accounts, setAccounts] = useState<Contact[]>([]);
  useEffect(() => {
    let current = true;
    api.contacts().then((list) => current && setContacts(list), () => {});
    api.accounts().then(
      (list) => current && setAccounts(list.filter((a) => a.same_phrase && a.address !== me).map((a) => ({ name: a.name, address: a.address }))),
      () => {},
    );
    return () => {
      current = false;
    };
  }, [me]);
  const names: Names = new Map();
  for (const a of accounts) names.set(a.address, `${a.name} (your account)`);
  for (const c of contacts) names.set(c.address, c.name);
  return { contacts, setContacts, accounts, names };
}

/** The address book: add, rename, remove, and pick one to pay. */
export function AddressBook({ contacts, onChange, onUse }: { contacts: Contact[]; onChange: (list: Contact[]) => void; onUse: (address: string) => void }) {
  const [adding, setAdding] = useState(false);
  const [renaming, setRenaming] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  const close = () => {
    setAdding(false);
    setRenaming(null);
    setName("");
    setAddress("");
    setProblem(null);
  };
  const save = async (event: FormEvent) => {
    event.preventDefault();
    try {
      onChange(await api.contactSave(name, renaming ?? address));
      close();
    } catch (e) {
      setProblem(message(e));
    }
  };

  return (
    <section>
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <h2 className="font-display text-lg font-bold">Address book</h2>
        {!adding && (
          <button
            type="button"
            className="text-sm font-semibold text-verdigris underline-offset-2 hover:underline"
            onClick={() => {
              close();
              setAdding(true);
            }}
          >
            Save an address
          </button>
        )}
      </div>
      {adding && (
        <Card className="mb-3 p-5">
          <form onSubmit={save} className="space-y-4">
            <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} placeholder="Who or what it is" autoFocus />
            <Field label="Address" mono value={address} onChange={(e) => setAddress(e.target.value)} placeholder="Paste the address" error={problem} />
            <div className="flex gap-2">
              <Button type="submit" disabled={!name.trim() || !address.trim()}>
                Save
              </Button>
              <Button type="button" variant="quiet" onClick={close}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}
      {contacts.length === 0 ? (
        !adding && <p className="text-sm text-slate">No saved addresses yet. Save one here, or after sending a payment, to pay it again without pasting.</p>
      ) : (
        <Card>
          <ul className="divide-y divide-line">
            {contacts.map((contact) =>
              renaming === contact.address ? (
                <li key={contact.address} className="p-4">
                  <form onSubmit={save} className="space-y-3">
                    <Field label={`New name for ${shorten(contact.address)}`} value={name} onChange={(e) => setName(e.target.value)} maxLength={32} error={problem} autoFocus />
                    <div className="flex gap-2">
                      <Button type="submit" disabled={!name.trim()}>
                        Rename
                      </Button>
                      <Button type="button" variant="quiet" onClick={close}>
                        Cancel
                      </Button>
                    </div>
                  </form>
                </li>
              ) : (
                <li key={contact.address} className="flex items-center gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-semibold">{contact.name}</div>
                    <div className="truncate font-mono text-xs text-slate">{shorten(contact.address, 12, 8)}</div>
                  </div>
                  <Button variant="quiet" className="px-3 py-1.5" onClick={() => onUse(contact.address)}>
                    Pay
                  </Button>
                  <RowAction
                    onClick={() => {
                      close();
                      setRenaming(contact.address);
                      setName(contact.name);
                    }}
                  >
                    Rename
                  </RowAction>
                  <RowAction
                    danger
                    onClick={() =>
                      api.contactRemove(contact.address).then(
                        (list) => {
                          close();
                          onChange(list);
                        },
                        (e) => setProblem(message(e)),
                      )
                    }
                  >
                    Remove
                  </RowAction>
                </li>
              ),
            )}
          </ul>
        </Card>
      )}
      {problem && !adding && !renaming && (
        <div className="mt-3">
          <Alert>{problem}</Alert>
        </div>
      )}
    </section>
  );
}

function RowAction({ danger = false, onClick, children }: { danger?: boolean; onClick: () => void; children: string }) {
  return (
    <button type="button" onClick={onClick} className={`shrink-0 rounded-md px-2 py-1 text-xs font-semibold text-slate ${danger ? "hover:text-danger" : "hover:text-ink"}`}>
      {children}
    </button>
  );
}
