// The production icon, as GitHub shows the Cordon app, whatever this build's channel.
import appIconUrl from "../../../../assets/prod/cordon-web-apple-touch-180.png";

export function CordonAppIcon(props: { readonly className?: string }) {
  return <img src={appIconUrl} alt="" className={props.className} />;
}
