---
title: "Перевірка формул і коду"
date: 2026-12-04
tags: ["lattice", "falcon"]
math: true
---

Перевіряємо рендеринг кільця поліномів $\mathcal{R}_q = \mathbb{Z}_q[X]/(X^n + 1)$:

$$\mathbf{s} = (s_1, s_2) \in \mathcal{R}_q^2, \quad s_1 + s_2 h \equiv c \pmod{q}$$

```python
def norm_sq(v):
    return sum(x * x for x in v)

