<?php

namespace App\Policies;

class OrderPolicy
{
    public function create(object $user): bool
    {
        return $user->canCreateOrders;
    }
}
