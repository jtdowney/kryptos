import unitest

pub fn main() -> Nil {
  unitest.defaults()
  |> unitest.ignored_tags(["wycheproof"])
  |> unitest.auto_workers
  |> unitest.run
}
