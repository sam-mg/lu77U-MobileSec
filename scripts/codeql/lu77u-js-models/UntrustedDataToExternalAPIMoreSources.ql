/**
 * @name Untrusted data passed to external API with additional heuristic
 *       sources
 * @description Data provided remotely is used in this external API without
 *              sanitization, which could be a security risk.
 * @id js/untrusted-data-to-external-api-more-sources
 * @kind path-problem
 * @precision low
 * @problem.severity error
 * @security-severity 7.8
 * @tags experimental
 *       security external/cwe/cwe-020
 */

import javascript
import semmle.javascript.security.dataflow.ExternalAPIUsedWithUntrustedDataQuery
import semmle.javascript.heuristics.AdditionalSources
import SafeReactHooks
import ExternalAPIUsedWithUntrustedDataFlow::PathGraph

module Flow = ExternalAPIUsedWithUntrustedDataFlow;

from Flow::PathNode source, Flow::PathNode sink, string api, string message
where
  Flow::flowPath(source, sink) and
  source.getNode() instanceof HeuristicSource and
  api = sink.getNode().(Sink).getApiName() and
  message = "Call to " + api + " with untrusted data from $@."
select sink, source, sink, message, source, source.toString()
