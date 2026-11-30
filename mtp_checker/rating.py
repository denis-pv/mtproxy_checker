"""Чистая математика рейтинга: без сети, без БД, без времени «изнутри».

Все функции детерминированы: `now` и `H` всегда передаются аргументами, поэтому тесты
не зависят от часов и порядка запуска.

Модель: экспоненциально взвешенная Beta-оценка.
    λ = 0.5 ** (dt / H)                       # затухание по реальному времени
    a, b  ← затухают, затем a += w (ответ) или b += w (отказ)
    rating = (a + 1) / (a + b + 2)            # приор Beta(1,1), всегда в (0, 1)
    n_eff  = a + b                            # эффективное число наблюдений
    score  = rating - 1.645 * se              # нижняя граница, ~5% квантиль
"""

import math
from dataclasses import dataclass

R_N_MAX = 64.0
PRIOR_SUM = 1.0
PRIOR_N = 1.0
Z_SCORE = 1.645

CATEGORY_STABLE = "стабильный"
CATEGORY_UNSTABLE = "нестабильный"
CATEGORY_DEAD = "мёртвый"
CATEGORY_UNKNOWN = "нет данных"


@dataclass(frozen=True)
class RatingState:
    a: float = 0.0
    b: float = 0.0
    t_last: float = 0.0


def decay(a, b, dt, half_life):
    """Затухание весов за dt секунд. dt <= 0 не меняет ничего."""
    if dt <= 0 or half_life <= 0:
        return a, b
    lam = 0.5 ** (dt / half_life)
    return a * lam, b * lam


def compute_rating(a, b):
    """Оценка вероятности ответа по текущим весам."""
    if a < 0:
        a = 0.0
    if b < 0:
        b = 0.0
    return (a + PRIOR_SUM) / (a + b + PRIOR_SUM + PRIOR_N)


def update(state, ok, now, half_life, weight=1.0):
    """Добавляет одно наблюдение и возвращает новое состояние (не мутирует вход)."""
    dt = max(0.0, now - (state.t_last or now))
    a, b = decay(state.a, state.b, dt, half_life)
    if ok:
        a += weight
    else:
        b += weight
    total = a + b
    if total > R_N_MAX:
        k = R_N_MAX / total
        a *= k
        b *= k
    return RatingState(a=a, b=b, t_last=now)


def display(state, now, half_life):
    """Рейтинг «на сейчас»: (rating, n_eff, score). Не меняет состояние."""
    dt = max(0.0, now - (state.t_last or now))
    a, b = decay(state.a, state.b, dt, half_life)
    rating = compute_rating(a, b)
    n_eff = a + b
    se = math.sqrt(rating * (1.0 - rating) / (n_eff + 2.0))
    score = rating - Z_SCORE * se
    return rating, n_eff, score


def category(rating, n_eff, min_eff=2.0):
    """Текстовая категория для отчёта. Решения принимает не она."""
    if n_eff < min_eff:
        return CATEGORY_UNKNOWN
    if rating >= 0.8:
        return CATEGORY_STABLE
    if rating >= 0.4:
        return CATEGORY_UNSTABLE
    return CATEGORY_DEAD


def format_rating(rating, n_eff, min_eff=2.0):
    return "%.2f (%s)" % (rating, category(rating, n_eff, min_eff))


def half_life_seconds(cfg):
    """Полураспад из конфига в секундах."""
    return float(cfg.get("half_life_days", 7)) * 86400.0
