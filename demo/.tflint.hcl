plugin "terraform" {
  enabled = true
  preset  = "all"
}

# The demo keeps its few variables next to the providers that use them.
rule "terraform_standard_module_structure" {
  enabled = false
}
