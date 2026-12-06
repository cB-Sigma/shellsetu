import { RectangleEllipsis } from "lucide-react";
import { useId, useState } from "react";
import type { LoginQuestion } from "../ssh/base";
import type { AnySession } from "../ssh/sessions";
import { Dialog } from "./Dialog";

/** The most of a server's text that is shown: enough for any real question, and a bound on what a server can put on screen. */
const MAX_TEXT = 400;

const clip = (text: string) => (text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT)}…` : text);

/**
 * A question of the login: the password a server takes, or one round of the server's own questions (a PAM password
 * prompt, a one-time code). The answers live in this dialog's state until they are handed to the connection, and go
 * with the dialog; a hidden answer is never shown. The server's words are shown as text, exactly as they came.
 *
 * The same dialog asks for the passphrase of a key from the keychain that is stored encrypted: that question is the
 * page's own, and its answer unlocks the key in this tab and goes nowhere else.
 */
export function AuthPromptDialog({ session, prompt, user }: Readonly<{ session: AnySession; prompt: LoginQuestion; user: string }>) {
	const titleId = useId();
	const bodyId = useId();
	const fieldId = useId();
	const [answers, setAnswers] = useState<string[]>(() => prompt.prompts.map(() => ""));
	// The questions keep their order for as long as the dialog is open, so their position names them.
	const fields = prompt.prompts.map((item, position) => ({ item, position, id: `${fieldId}-${position}` }));
	const setAnswer = (position: number, value: string) => {
		setAnswers(current => current.map((answer, at) => (at === position ? value : answer)));
	};
	const host = session.target.name;
	const own = prompt.kind !== "server";
	const words = wordsFor(prompt, user, host);
	const cancel = () => session.answerAuthPrompt(null);
	const name = prompt.name.trim();
	const instruction = prompt.instruction.trim();

	return (
		<Dialog onClose={cancel} labelledBy={titleId} describedBy={bodyId} width={440} dismissable={false} className="auth-prompt">
			<form
				onSubmit={event => {
					event.preventDefault();
					session.answerAuthPrompt(answers);
				}}
			>
				<div className="dialog-head">
					<div className="dialog-icon">
						<RectangleEllipsis size={18} />
					</div>
					<div className="grow">
						<h2 id={titleId}>{words.title}</h2>
						<p id={bodyId}>{words.body}</p>
					</div>
				</div>
				<div className="dialog-body">
					{!own && (name || instruction) && (
						<p className="auth-prompt-says">
							{name && <strong>{clip(name)}</strong>}
							{instruction && <span>{clip(instruction)}</span>}
						</p>
					)}
					{fields.map(field => (
						<AnswerField
							key={field.id}
							id={field.id}
							label={own ? words.label : clip(field.item.text.trim()) || "Answer"}
							echo={field.item.echo}
							first={field.position === 0}
							value={answers[field.position]}
							onChange={value => setAnswer(field.position, value)}
						/>
					))}
					{prompt.kind === "passphrase" && prompt.wrong && (
						<span className="field-error" role="alert">
							{prompt.keychain ? "That passphrase does not unlock your keychain." : "That passphrase does not unlock this key."}
						</span>
					)}
				</div>
				<div className="dialog-foot">
					<span className="grow">{words.foot}</span>
					<button type="button" className="btn" onClick={cancel}>
						Cancel
					</button>
					<button type="submit" className="btn primary">
						{words.submit}
					</button>
				</div>
			</form>
		</Dialog>
	);
}

interface Words {
	title: string;
	body: string;
	/** The field's label for the page's own questions; the server's questions carry their own. */
	label: string;
	foot: string;
	submit: string;
}

const SENT = "Sent inside the SSH connection. Not stored.";

/** What the dialog says around the question, by whose question it is. */
function wordsFor(prompt: LoginQuestion, user: string, host: string): Words {
	if (prompt.kind === "passphrase" && prompt.keychain) {
		return {
			title: "Unlock your keychain",
			body: `This connection to ${host} logs in with an identity from your keychain, which is locked in this tab.`,
			label: "Keychain passphrase",
			foot: "Unlocks the keychain in this tab until it locks again. Not sent, not stored.",
			submit: "Unlock",
		};
	}
	if (prompt.kind === "passphrase") {
		return {
			title: `Passphrase for the key “${clip(prompt.name)}”`,
			body: `This key from your keychain is stored encrypted. Its passphrase is asked for each time the key is used to log in to ${host}.`,
			label: "Passphrase",
			foot: "Unlocks the key in this tab. Not sent, not stored.",
			submit: "Unlock",
		};
	}
	if (prompt.kind === "password") return { title: `Password for ${user}@${host}`, body: "This server takes a password for this user.", label: "Password", foot: SENT, submit: "Log in" };
	return { title: `${host} asks`, body: `To log in as ${user}, the server wants an answer. The question is the server's own, in its words.`, label: "Answer", foot: SENT, submit: "Continue" };
}

type AnswerFieldProps = Readonly<{ id: string; label: string; echo: boolean; first: boolean; value: string; onChange: (value: string) => void }>;

/** One question and the box for its answer; a hidden answer is typed as a password. */
function AnswerField({ id, label, echo, first, value, onChange }: AnswerFieldProps) {
	return (
		<div className="field">
			<label htmlFor={id}>{label}</label>
			<input
				id={id}
				className="input"
				type={echo ? "text" : "password"}
				data-autofocus={first || undefined}
				autoComplete="off"
				autoCapitalize="off"
				autoCorrect="off"
				spellCheck={false}
				value={value}
				onChange={event => onChange(event.target.value)}
			/>
		</div>
	);
}
