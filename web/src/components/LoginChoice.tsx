import { BadgeCheck, KeyRound, RectangleEllipsis } from "lucide-react";
import { useId } from "react";
import { authStore } from "../auth/signIn";
import { useStore } from "../lib/store";
import { LOGIN_LABEL, loginMethods, type LoginMethod } from "../ssh/login";

const ICON: Record<LoginMethod, React.ReactNode> = {
	certificate: <BadgeCheck size={14} />,
	key: <KeyRound size={14} />,
	password: <RectangleEllipsis size={14} />,
};

/** The small picture of a login method, beside its name. */
export function LoginIcon({ method }: Readonly<{ method: LoginMethod }>) {
	return ICON[method];
}

/**
 * How a connection logs in: a radio group, one row per method this deployment offers (the certificate from sign-in
 * only where the service signs certificates). One Tab stop; the arrow keys move the choice, as in any radio group.
 */
export function LoginChoice({ value, onChange }: Readonly<{ value: LoginMethod; onChange(value: LoginMethod): void }>) {
	const name = useId();
	const labelId = useId();
	const signed = useStore(authStore, auth => auth.certificates);
	return (
		<div className="login-choice">
			<span className="label" id={labelId}>
				Log in with
			</span>
			<div className="login-options" role="radiogroup" aria-labelledby={labelId}>
				{loginMethods(signed).map(method => (
					<label key={method} data-checked={method === value || undefined}>
						<input type="radio" className="sr-only" name={name} value={method} checked={method === value} onChange={() => onChange(method)} />
						{ICON[method]}
						<span>{LOGIN_LABEL[method]}</span>
					</label>
				))}
			</div>
		</div>
	);
}
