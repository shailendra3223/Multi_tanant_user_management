package management

type Pagination struct {
	Page   int    `form:"page"`
	Limit  int    `form:"limit"`
	Search string `form:"search"`
}

func (p Pagination) normalize() (int, int) {
	if p.Page < 1 {
		p.Page = 1
	}
	if p.Limit < 1 {
		p.Limit = 20
	}
	if p.Limit > 100 {
		p.Limit = 100
	}
	return p.Page, p.Limit
}

type TenantRequest struct {
	Name string `json:"name" binding:"required,min=2,max=150"`
	Code string `json:"code" binding:"required,min=2,max=50"`
}

type TenantOnboardingRequest struct {
	Name           string `json:"name" binding:"required,min=2,max=150"`
	Code           string `json:"code" binding:"required,min=2,max=50"`
	AdminEmail     string `json:"admin_email" binding:"required,email,max=255"`
	AdminPassword  string `json:"admin_password" binding:"required,min=12,max=72"`
	AdminFirstName string `json:"admin_first_name" binding:"required,min=1,max=100"`
	AdminLastName  string `json:"admin_last_name" binding:"required,min=1,max=100"`
}

type Tenant struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	Status    string `json:"status"`
	CreatedAt any    `json:"created_at"`
	UpdatedAt any    `json:"updated_at"`
}

type UserRequest struct {
	Email     string `json:"email" binding:"required,email,max=255"`
	Password  string `json:"password" binding:"omitempty,min=12,max=72"`
	FirstName string `json:"first_name" binding:"required,min=1,max=100"`
	LastName  string `json:"last_name" binding:"required,min=1,max=100"`
}

type UserUpdateRequest struct {
	FirstName string `json:"first_name" binding:"required,min=1,max=100"`
	LastName  string `json:"last_name" binding:"required,min=1,max=100"`
}

type MembershipRequest struct {
	Status string `json:"status" binding:"required,oneof=active suspended"`
}

type AssociateRequest struct {
	Email string `json:"email" binding:"required,email,max=255"`
}

type RoleRequest struct {
	Name        string `json:"name" binding:"required,min=2,max=100"`
	Description string `json:"description" binding:"max=500"`
}

type RoleAssignmentRequest struct {
	RoleIDs []string `json:"role_ids" binding:"required,min=1,dive,uuid"`
}

type PermissionAssignmentRequest struct {
	PermissionIDs []string `json:"permission_ids" binding:"required,min=1,dive,uuid"`
}
