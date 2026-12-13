<?php

namespace App\Http\Controllers;

class OrdersController
{
    public function store(): void
    {
        $this->authorize('create', Order::class);
        dd('fixture');
    }
}
