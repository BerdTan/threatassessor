resource "aws_iam_role" "ci" {
  assume_role_policy = jsonencode({
    Statement = [{
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:example-org/app:ref:refs/heads/main" }
      }
    }]
  })
}
