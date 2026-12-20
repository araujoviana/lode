# Third-Party Notices

## microsoft/tgrep (MIT License)

Lode adapts several design concepts (not as a crate dependency) from
[`microsoft/tgrep`](https://github.com/microsoft/tgrep):

- Multiply-xorshift hasher for 24-bit packed trigrams (`TrigramHasher`).
- `regex-syntax` HIR-to-trigram `QueryPlan` (`And` / `All` / `Or` / `MatchAll`) decomposition.
- Bounded-batch external merge sort for capping peak memory during index builds.
- Windows-safe deferred deletion of unmapped old index generation directories.

Original copyright and license notice:

> MIT License
>
> Copyright (c) Microsoft Corporation / Shengyu Fu
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
