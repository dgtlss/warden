<?php

declare(strict_types=1);

use App\Http\Controllers\OrdersController;
use Illuminate\Support\Facades\Route;

Route::middleware(['auth', 'can:create,order'])->post('orders', [OrdersController::class, 'store']);
Route::get('about', fn (): string => 'About');
Route::get('api/summary', fn (): array => []);
