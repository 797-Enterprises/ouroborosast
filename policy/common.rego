# METADATA
# title: Shared thresholds
# description: Defaults come from data.json; operators may override individual keys
#   through data.ouroborosast.overrides (written by the CLI from --fp-rate-max etc.).
package ouroborosast.common

default overrides := {}

overrides := data.ouroborosast.overrides

thresholds := object.union(data.ouroborosast.defaults, overrides)
