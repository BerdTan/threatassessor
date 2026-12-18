resource "aws_iam_role" "ci" {
  assume_role_policy = jsonencode({
    Statement = [{
      Condition = {
        StringLike = { "token.actions.githubusercontent.com:sub" = "repo:example-org/*" }
      }
    }]
  })
}
