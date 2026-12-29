import type { SVGProps } from "react";

import { CORDON_MARK_PATH } from "./cordonMarkPath";

export function CordonMark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg {...props} viewBox="12 13 40 38" xmlns="http://www.w3.org/2000/svg">
      <path d={CORDON_MARK_PATH} fill="currentColor" />
    </svg>
  );
}
