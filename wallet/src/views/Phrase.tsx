import { useMemo, useState, type FormEvent } from "react";
import { Alert, Button, Card, Field } from "../ui";

/** The 24 words, numbered. Deliberately no copy button: a phrase belongs on
 *  paper, not on a clipboard other programs can read. */
export function PhraseGrid({ phrase }: { phrase: string }) {
  return (
    <ol className="grid grid-cols-3 gap-2 sm:grid-cols-4">
      {phrase.split(" ").map((word, i) => (
        <li key={i} className="flex items-baseline gap-2 rounded-lg border border-line bg-fog px-2.5 py-2">
          <span className="w-5 text-right font-mono text-[10px] text-slate">{i + 1}</span>
          <span className="font-mono text-sm font-semibold">{word}</span>
        </li>
      ))}
    </ol>
  );
}

/** Shown once after a wallet is created: write the phrase down, then prove it. */
export function PhraseBackup({ phrase, onDone }: { phrase: string; onDone: () => void }) {
  const words = phrase.split(" ");
  const [checking, setChecking] = useState(false);
  // Three different positions, chosen once.
  const asked = useMemo(() => {
    const picks = new Set<number>();
    const random = new Uint32Array(1);
    while (picks.size < 3) {
      crypto.getRandomValues(random);
      picks.add(random[0] % words.length);
    }
    return [...picks].sort((a, b) => a - b);
  }, [phrase]);
  const [answers, setAnswers] = useState(["", "", ""]);
  const [wrong, setWrong] = useState(false);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (asked.every((position, i) => answers[i].trim().toLowerCase() === words[position])) {
      onDone();
    } else {
      setWrong(true);
    }
  };

  if (checking) {
    return (
      <Card className="p-6">
        <form onSubmit={submit} className="space-y-4">
          <h1 className="font-display text-xl font-bold">Check your copy</h1>
          <p className="text-sm text-slate">Type these three words from what you wrote down.</p>
          {asked.map((position, i) => (
            <Field
              key={position}
              label={`Word ${position + 1}`}
              mono
              value={answers[i]}
              autoFocus={i === 0}
              onChange={(e) => {
                setWrong(false);
                setAnswers(answers.map((a, j) => (j === i ? e.target.value : a)));
              }}
            />
          ))}
          {wrong && <Alert>That does not match. Check your copy against the phrase and try again.</Alert>}
          <Button type="submit" disabled={answers.some((a) => !a.trim())} className="w-full">
            Finish
          </Button>
          <button
            type="button"
            onClick={() => {
              setChecking(false);
              setAnswers(["", "", ""]);
              setWrong(false);
            }}
            className="w-full text-sm font-semibold text-verdigris hover:underline"
          >
            Show the phrase again
          </button>
        </form>
      </Card>
    );
  }

  return (
    <Card className="space-y-4 p-6">
      <h1 className="font-display text-xl font-bold">Write down your recovery phrase</h1>
      <p className="text-sm text-slate">
        These 24 words, in this order, are your wallet. With them you can restore it on any computer, even if this one
        is lost or you forget the password.
      </p>
      <PhraseGrid phrase={phrase} />
      <Alert tone="caution">
        Write them on paper and keep it somewhere safe. Do not photograph them or save them in a file, an email or a
        cloud note. Anyone who reads them can take your coins, and nobody can replace them if you lose them.
      </Alert>
      <Button onClick={() => setChecking(true)} className="w-full">
        I have written them down
      </Button>
    </Card>
  );
}
